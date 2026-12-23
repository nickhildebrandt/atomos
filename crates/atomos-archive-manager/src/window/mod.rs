// SPDX-License-Identifier: GPL-3.0-or-later

//! The Archive Manager's window: the archive's folders in a sidebar, its
//! files in a list, the kit's path bar, which becomes the search, its View
//! Options, the operations indicator, and the dialogs every operation asks
//! through (File Roller 44.8's `FrWindow`, `src/fr-window.c`, laid out as
//! the desktop's apps of locations are: the rulebook, R23.1, R23.4 and
//! R23.5).
//!
//! The window is the view of its [`Session`](crate::session::Session):
//! what the list shows, where it is, whether work runs, are the session's
//! properties, bound here. The operations -- extract, add, delete,
//! rename, save as, test, open a member -- are in [`operations`], each
//! asking what it needs and running the engine through the session.

mod actions;
mod imp;
pub mod operations;

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_archive_manager_model::path::EntryPath;
use atomos_archive_manager_model::reading::Reader;
use atomos_desktop_kit::label::{self, Label};
use atomos_desktop_kit::motion;
use atomos_desktop_kit::sidebar::{Sidebar, SidebarItem, SidebarSection};
use atomos_desktop_kit::window_state;
use gtk::gdk::{Key, ModifierType};

use crate::item::{Columns, Item};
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

/// The column the list is sorted by, and which way, as the settings write
/// them.
fn sort_of(sorter: &gtk::ColumnViewSorter) -> (SortMethod, SortType) {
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
    (method, order)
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
    /// archive; the archives it opens are read by `reader`.
    #[must_use]
    pub fn new(application: &adw::Application, settings: &gio::Settings, reader: &Reader) -> Self {
        let window: Self = glib::Object::builder()
            .property("application", application)
            .property("settings", settings)
            .build();
        window.session().read_by(reader);
        window.made();
        window
    }

    /// Joins the template's parts to the session and the settings, and
    /// gives the pages their motion.
    fn made(&self) {
        let imp = self.imp();
        let session = self.session();
        let settings = self.settings();
        // The empty page and the archive's are the window's two views, and
        // the list and a search's nothing found two states of one: each
        // crossfades.
        motion::content(&imp.pages);
        motion::content(&imp.found);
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
        settings
            .bind(keys::SHOW_HIDDEN, &session, "show-hidden")
            .get_only()
            .build();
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
        for key in [
            keys::SHOW_SIZE,
            keys::SHOW_TYPE,
            keys::SHOW_TIME,
            keys::SHOW_PATH,
        ] {
            settings.connect_changed(
                Some(key),
                glib::clone!(
                    #[weak(rename_to = window)]
                    self,
                    move |_, _| window.arranged()
                ),
            );
        }
        for property in ["all-files", "query"] {
            session.connect_notify_local(
                Some(property),
                glib::clone!(
                    #[weak(rename_to = window)]
                    self,
                    move |_, _| {
                        window.arranged();
                        window.searched();
                    }
                ),
            );
        }
        // An empty list stays empty without a word of the list's own:
        // whether a search found nothing is asked again wherever it went.
        session.connect_location_notify(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |_| window.searched()
        ));
        session.items().connect_items_changed(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |items, from, _, added| {
                window.described(items, from, added);
                window.searched();
            }
        ));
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
        for button in [
            &*imp.add_button,
            &*imp.menu_button,
            &*imp.empty_menu_button,
            &*imp.content_menu_button,
        ] {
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

    /// Shows the columns the settings name ([`Window::columns`]) where the
    /// window is wide; a narrow window shows the name column alone, with
    /// the rest in a line under each name ([`Item::describe`]).
    fn arranged(&self) {
        let imp = self.imp();
        let shown = self.columns();
        let wide = !self.narrow();
        imp.size_column.set_visible(wide && shown.size);
        imp.type_column.set_visible(wide && shown.kind);
        imp.time_column.set_visible(wide && shown.time);
        imp.path_column.set_visible(wide && shown.location);
        let items = self.session().items();
        self.described(&items, 0, items.n_items());
    }

    /// The columns the settings show, the location only where files of
    /// many folders are listed -- every file, as upstream, or what a
    /// search found.
    fn columns(&self) -> Columns {
        let session = self.session();
        let settings = self.settings();
        Columns {
            location: (session.all_files() || !session.query().is_empty())
                && settings.boolean(keys::SHOW_PATH),
            size: settings.boolean(keys::SHOW_SIZE),
            kind: settings.boolean(keys::SHOW_TYPE),
            time: settings.boolean(keys::SHOW_TIME),
        }
    }

    /// Shows the list, or that a search found nothing (the rulebook,
    /// R23.6): an empty folder is an empty list, an empty search is said.
    fn searched(&self) {
        let session = self.session();
        let nothing = !session.query().is_empty() && session.items().n_items() == 0;
        self.imp()
            .found
            .set_visible_child_name(if nothing { "none" } else { "list" });
    }

    /// Writes the narrow list's line of the `count` rows of `items` from
    /// `from`: what the columns shown would show. A wide window shows no
    /// such line, and writes none: going narrow writes every row's
    /// ([`Window::arranged`]), so that a wide list of many rows costs
    /// nothing for it (measurement 0129).
    fn described(&self, items: &gio::ListStore, from: u32, count: u32) {
        if !self.narrow() {
            return;
        }
        let shown = self.columns();
        for item in
            (from..from + count).filter_map(|position| items.item(position).and_downcast::<Item>())
        {
            item.describe(shown);
        }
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

    /// Sorts the list as the settings say, and has every later sort --
    /// a column's header clicked, or the View Options -- written the
    /// moment it changes and shown by the View Options' items.
    fn sorted_as_saved(&self) {
        let settings = self.settings();
        self.sort(
            settings::enumerated::<SortMethod>(&settings, keys::SORT_METHOD),
            settings::enumerated::<SortType>(&settings, keys::SORT_TYPE),
        );
        // A column view always has its sorter.
        let sorting = self
            .imp()
            .list
            .sorter()
            .and_downcast::<gtk::ColumnViewSorter>()
            .map(|sorter| {
                let handler = sorter.connect_changed(glib::clone!(
                    #[weak(rename_to = window)]
                    self,
                    move |sorter, _| window.sorted(sorter)
                ));
                (sorter, handler)
            });
        self.imp().sorting.replace(sorting);
    }

    /// Sorts the list by `method`, as `order` says.
    pub(crate) fn sort(&self, method: SortMethod, order: SortType) {
        let imp = self.imp();
        let column = match method {
            SortMethod::Name => &imp.name_column,
            SortMethod::Size => &imp.size_column,
            SortMethod::Type => &imp.type_column,
            SortMethod::Time => &imp.time_column,
            SortMethod::Path => &imp.path_column,
        };
        let order = match order {
            SortType::Ascending => gtk::SortType::Ascending,
            SortType::Descending => gtk::SortType::Descending,
        };
        imp.list.sort_by_column(Some(&**column), order);
    }

    /// Writes the sort the list has now, and has the View Options show it.
    fn sorted(&self, sorter: &gtk::ColumnViewSorter) {
        let (method, order) = sort_of(sorter);
        let settings = self.settings();
        settings::set_enumerated(&settings, keys::SORT_METHOD, method);
        settings::set_enumerated(&settings, keys::SORT_TYPE, order);
        actions::sorted(self, method, order);
    }

    /// The sidebar, the kit's (R2.3): the archive, then the folders at its
    /// top under "Folders", the hidden ones left out unless hidden files
    /// are shown; an item chosen shows its folder, and the item of the
    /// folder shown is the one selected.
    fn sidebar(&self) {
        let imp = self.imp();
        let session = self.session();
        let sidebar = &*imp.sidebar;
        let top = SidebarSection::new();
        top.bind_model(Some(&session.roots()), |object| {
            sidebar_item(object, "package-x-generic-symbolic")
        });
        let folders = SidebarSection::new();
        folders.set_title(Some(translated(messages::FOLDERS).as_str()));
        folders.bind_model(Some(&session.folders()), |object| {
            sidebar_item(object, "folder-symbolic")
        });
        sidebar.append(&top);
        sidebar.append(&folders);
        let filter = gtk::CustomFilter::new(glib::clone!(
            #[weak]
            session,
            #[weak]
            folders,
            #[upgrade_or]
            true,
            move |object| {
                session.show_hidden()
                    || object.downcast_ref::<SidebarItem>().is_none_or(|item| {
                        item.section().as_ref() != Some(&folders)
                            || !item.title().is_some_and(|title| title.starts_with('.'))
                    })
            }
        ));
        sidebar.set_filter(Some(filter.clone()));
        session.connect_show_hidden_notify(move |_| filter.changed(gtk::FilterChange::Different));
        sidebar.connect_activated(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |sidebar, index| window.chosen(sidebar, index)
        ));
        session.connect_location_notify(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |_| window.marked()
        ));
        session.folders().connect_items_changed(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |_, _, _, _| window.marked()
        ));
    }

    /// Shows the folder of the sidebar's item at `index`, and, where the
    /// sidebar lies over the list, gives the list its place back.
    fn chosen(&self, sidebar: &Sidebar, index: u32) {
        let imp = self.imp();
        let session = self.session();
        if sidebar.item(index).is_none() {
            return;
        }
        // The archive's item is the first, its folders' follow in order.
        let folder = index
            .checked_sub(1)
            .and_then(|position| session.folders().item(position))
            .and_downcast::<Item>()
            .map_or_else(EntryPath::root, |item| item.path());
        self.show_folder(&folder);
        if imp.split_view.is_collapsed() {
            imp.split_view.set_show_sidebar(false);
        }
    }

    /// Selects the sidebar's item of the folder shown: the archive's at its
    /// top, the folder's at the top the folder is in otherwise.
    fn marked(&self) {
        let imp = self.imp();
        let session = self.session();
        let folder = session.folder();
        let folders = session.folders();
        let position = (0..folders.n_items()).find(|&position| {
            folders
                .item(position)
                .and_downcast::<Item>()
                .is_some_and(|item| folder.starts_with(&item.path()))
        });
        let index = match position {
            // The archive's item comes first, alone in its section.
            Some(position) => position + 1,
            None => 0,
        };
        imp.sidebar.set_selected(index);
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
            .bind_property("location", &*imp.path_bar, "location")
            .sync_create()
            .build();
        session
            .bind_property("title", &*imp.path_bar, "root-label")
            .sync_create()
            .build();
        imp.path_bar
            .bind_property("query", &session, "query")
            .sync_create()
            .build();
        imp.path_bar.connect_navigate(glib::clone!(
            #[weak(rename_to = window)]
            self,
            #[upgrade_or]
            false,
            move |_, location| {
                let gone = window.session().go_to_location(location);
                if gone {
                    window.folders();
                }
                gone
            }
        ));
        // Typing in the list searches, as in GNOME Files.
        imp.path_bar.set_key_capture_widget(Some(&*imp.list));
        // The primary menu and the operations indicator sit above the
        // sidebar while it shows, above the content while it does not.
        imp.split_view
            .bind_property("show-sidebar", &*imp.unsided, "visible")
            .invert_boolean()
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
    /// was clicked. Work running is cancelled in the operations indicator.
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
            self.show_folder(&item.path());
        } else {
            operations::open_member(self, &item, false);
        }
    }

    /// Turns each action on where it can act now.
    pub(crate) fn update_actions(&self) {
        actions::update(self);
    }

    /// Writes whether the sidebar shows and the name column's width, as
    /// upstream did as the window closed; the kit writes its size
    /// ([`remembered`]), and the sort is written as it changes. A window
    /// narrow enough to collapse its sidebar hides it, which says nothing
    /// of whether the person wants it shown, so the setting is kept.
    pub(crate) fn save(&self) {
        let imp = self.imp();
        let settings = self.settings();
        if !imp.split_view.is_collapsed() {
            let _ = settings.set_boolean(keys::VIEW_SIDEBAR, imp.split_view.shows_sidebar());
        }
        let _ = settings.set_int(keys::NAME_COLUMN_WIDTH, imp.name_column.fixed_width());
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
        self.toasted(adw::Toast::builder().title(text).use_markup(false).build());
    }

    /// Says a result in a toast with one action, the button `label` that
    /// does `then` (the rulebook, R23.5): the files extracted a click
    /// away, say.
    pub fn toast_with(&self, text: &str, label: Label, then: impl Fn() + 'static) {
        let toast = adw::Toast::builder().title(text).use_markup(false).build();
        label::set_toast_button(&toast, label, messages::translated);
        toast.connect_button_clicked(move |_| then());
        self.toasted(toast);
    }

    /// Shows `toast` in place of the one shown, which is said and done
    /// with: the latest result is the one a person wants to read, and is
    /// never queued behind an older one.
    fn toasted(&self, toast: adw::Toast) {
        let imp = self.imp();
        if let Some(shown) = imp.toast.replace(Some(toast.clone())) {
            shown.dismiss();
        }
        imp.toasts.add_toast(toast);
    }

    /// Opens the archive at `path` in this window.
    pub fn open(&self, path: &std::path::Path) {
        operations::open(self, path);
    }

    /// Shows the folder of the archive at `path`.
    pub fn show_folder(&self, path: &EntryPath) {
        self.session().go_to(path);
        self.folders();
    }

    /// Lists the folder shown rather than every file, through the list
    /// mode's action, so that the View Options and the settings say so.
    pub(crate) fn folders(&self) {
        self.change_action_state(
            "list-mode",
            &settings::nick_of(ListMode::AsFolder).to_variant(),
        );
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

/// The sidebar's item of `object`, an [`Item`] of the session's, by its
/// name and `icon`.
fn sidebar_item(object: &glib::Object, icon: &str) -> SidebarItem {
    let name = object
        .downcast_ref::<Item>()
        .map_or_else(String::new, Item::name);
    let item = SidebarItem::new(&name);
    item.set_icon_name(Some(icon));
    item
}

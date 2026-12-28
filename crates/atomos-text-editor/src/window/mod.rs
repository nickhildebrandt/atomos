// SPDX-License-Identifier: GPL-3.0-or-later

//! The window: a header bar, the tabs of its pages, the Vim status bar, the
//! folder it opened at the start (`crate::folder_pane`), and the visible
//! page's properties at the end, both in the kit's utility panes
//! (`atomos_desktop_kit::utility_pane`), beside the text, over it, or as
//! bottom sheets, as the width asks (GNOME Text Editor 51.0's
//! `EditorWindow`, `src/editor-window.c`, `src/editor-window-actions.c`,
//! `src/editor-window-dnd.c`).
//!
//! The window is a view: the [`Session`] owns its documents, and
//! [`Windows`] opens them in it; the window shows the visible page's title,
//! binds its properties panel and status bar to it, and asks before a
//! document with unsaved changes is closed.

mod actions;
mod imp;

use std::time::Duration;

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_desktop_kit::inhibit::{Inhibitor, Reason};
use atomos_desktop_kit::utility_pane::UtilityPane;
use atomos_drafts::{Confirmation, Ending};
use sourceview5::prelude::BufferExt as _;

use crate::application::Windows;
use crate::document::Document;
use crate::folder_pane::FolderPane;
use crate::messages::{self, filled};
use crate::page::{self, Page};
use crate::properties::Panel;
use crate::recent::Recent;
use crate::save_changes::{self, Answer};
use crate::session::Session;
use crate::settings::{self, Keybindings, keys};

/// How close to the top the pointer reveals the header bar in fullscreen.
const REVEAL_DISTANCE: f64 = 8.0;

/// How long the header bar stays after the pointer leaves it in
/// fullscreen.
const HIDE_DELAY: Duration = Duration::from_millis(1000);

/// The icon of a page with unsaved changes, on its tab and nowhere else
/// (upstream's own `document-modified-symbolic`).
pub const MODIFIED_ICON: &str = "document-edit-symbolic";

/// The mark of a file reached as the administrator, on its tab and in the
/// header bar (upstream's own `document-admin-symbolic`).
pub const ADMINISTRATOR_ICON: &str = "dialog-warning-symbolic";

glib::wrapper! {
    /// One window of the Text Editor.
    pub struct Window(ObjectSubclass<imp::Window>)
        @extends adw::ApplicationWindow, gtk::ApplicationWindow, gtk::Window, gtk::Widget,
        @implements gio::ActionGroup, gio::ActionMap, gtk::Accessible, gtk::Buildable,
            gtk::ConstraintTarget, gtk::Native, gtk::Root, gtk::ShortcutManager;
}

impl Window {
    /// A new window among `windows`, without pages.
    #[must_use]
    pub fn new(windows: &Windows) -> Self {
        let session = windows.session();
        let window: Self = glib::Object::builder()
            .property("application", session.application())
            .build();
        let _ = window.imp().windows.set(windows.clone());
        window.bind_session(&session);
        // The actions apps offer on files are read from the first window
        // on, so that its first menu finds them.
        drop(windows.file_actions());
        window
    }

    /// The application's windows, this one among them.
    #[must_use]
    pub fn windows(&self) -> Option<Windows> {
        self.imp().windows.get().cloned()
    }

    /// The session of the window's documents.
    #[must_use]
    pub fn session(&self) -> Option<Session> {
        self.windows().map(|windows| windows.session())
    }

    /// The window's tab view.
    #[must_use]
    pub fn tab_view(&self) -> adw::TabView {
        self.imp().tab_view.clone()
    }

    /// The window's pages, in their order.
    #[must_use]
    pub fn pages(&self) -> Vec<Page> {
        let tab_view = &self.imp().tab_view;
        (0..tab_view.n_pages())
            .filter_map(|index| tab_view.nth_page(index).child().downcast::<Page>().ok())
            .collect()
    }

    /// Adds `page` after the visible one, or at the end where `at_end`.
    pub fn add_page(&self, page: &Page, at_end: bool) {
        let tab_view = &self.imp().tab_view;
        let tab = if at_end {
            tab_view.append(page)
        } else {
            match tab_view.selected_page() {
                Some(selected) => tab_view.add_page(page, Some(&selected)),
                None => tab_view.append(page),
            }
        };
        page.bind_property("title", &tab, "title")
            .sync_create()
            .build();
        // The tab's icon marks unsaved changes, and its indicator a file
        // reached as the administrator, as upstream's
        // (`editor-window.c:1250-1255`, `editor-page.c:715-734`), each in
        // Adwaita's icon (R10.3).
        page.bind_property("is-modified", &tab, "icon")
            // `Some` always: a `None` from the transform leaves the icon as
            // it was, so a saved page would keep it.
            .transform_to(|_, modified: bool| Some(modified.then(|| icon(MODIFIED_ICON))))
            .sync_create()
            .build();
        page.document()
            .bind_property("file", &tab, "indicator-icon")
            .transform_to(|_, file: Option<gio::File>| {
                Some(
                    file.filter(|file| file.has_uri_scheme(crate::document::ADMINISTRATOR))
                        .map(|_| icon(ADMINISTRATOR_ICON)),
                )
            })
            .sync_create()
            .build();
        page.document()
            .bind_property("busy", &tab, "loading")
            .sync_create()
            .build();
        // Upstream follows the document's file; a draft's tooltip is its
        // title, which follows its text, so the page's title is followed too.
        tab.set_tooltip(&tab_tooltip(page));
        let weak = tab.downgrade();
        page.connect_notify_local(Some("title"), move |page, _| {
            if let Some(tab) = weak.upgrade() {
                tab.set_tooltip(&tab_tooltip(page));
            }
        });
        let weak = tab.downgrade();
        page.document().connect_notify_local(
            Some("file"),
            glib::clone!(
                #[weak]
                page,
                move |_, _| {
                    if let Some(tab) = weak.upgrade() {
                        tab.set_tooltip(&tab_tooltip(&page));
                    }
                }
            ),
        );
    }

    /// Shows `page`, and gives it the focus.
    pub fn raise(&self, page: &Page) {
        let tab_view = &self.imp().tab_view;
        let tab = tab_view.page(page);
        tab_view.set_selected_page(&tab);
        page.grab_focus();
    }

    /// Builds the parts the template leaves to code.
    fn set_up(&self) {
        let imp = self.imp();
        atomos_desktop_kit::motion::content(&imp.stack);
        atomos_desktop_kit::motion::instant(&imp.open_button_stack);
        actions::main_menu_key(self);
        let popover = imp.open_popover();
        popover.connect_local(
            "recent-activated",
            false,
            glib::clone!(
                #[weak(rename_to = window)]
                self,
                #[upgrade_or]
                None,
                move |values| {
                    if let Some(Ok(recent)) = values.get(1).map(glib::Value::get::<Recent>)
                        && let Some(windows) = window.windows()
                    {
                        windows.open_recent(&window, &recent);
                    }
                    None
                }
            ),
        );
        imp.open_button.set_popover(Some(popover));
        atomos_desktop_kit::accessible::name_toggle(&imp.open_button);

        let zoom = self.zoom_box();
        imp.primary_popover.add_child(&zoom, "zoom");
        imp.primary_popover.connect_show(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |_| crate::file_actions::offer(&window)
        ));

        imp.pages_box.append(imp.statusbar());

        let panel = glib::Object::new::<Panel>();
        panel.set_vexpand(true);
        imp.properties_box.append(&panel);
        self.bind_property("visible-page", &panel, "page")
            .sync_create()
            .build();

        // The pane's own action: Alt+Return and the header's toggle.
        self.add_action(&imp.properties_utility_pane.action("toggle-properties"));

        self.set_up_folder();
        self.follow_tab_view();
        imp.stack.set_visible_child_name("empty");
        self.connect_fullscreened_notify(Window::fullscreen_changed);
        self.set_up_drop();
        self.visible_page_changed();
    }

    /// Follows the folder pane: its toggle in the header and its key while
    /// there is a folder, a file activated in it opened here, and the pane
    /// over the text closed once it has opened one.
    fn set_up_folder(&self) {
        let imp = self.imp();
        let utility = &imp.folder_utility_pane;
        self.add_action(&utility.action("toggle-folder"));
        utility
            .bind_property("available", &*imp.folder_button, "visible")
            .sync_create()
            .build();
        imp.folder_pane.connect_folder_notify(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |pane| window.folder_changed(pane)
        ));
        imp.folder_pane.connect_file_activated(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |_, file| {
                if let Some(windows) = window.windows() {
                    windows.open(&window, file, None);
                }
                window.imp().folder_utility_pane.close_after_use();
            }
        ));
        self.folder_changed(&imp.folder_pane);
    }

    /// The window opened a folder, or closed it: the pane shows with it.
    fn folder_changed(&self, pane: &FolderPane) {
        let opened = pane.folder().is_some();
        let utility = &self.imp().folder_utility_pane;
        utility.set_available(opened);
        utility.set_open(opened);
    }

    /// The folder pane.
    #[must_use]
    pub fn folder_pane(&self) -> FolderPane {
        self.imp().folder_pane.clone()
    }

    /// The kit's utility pane that shows the folder.
    #[must_use]
    pub fn folder_utility_pane(&self) -> UtilityPane {
        self.imp().folder_utility_pane.get()
    }

    /// The kit's utility pane that shows the visible document's
    /// properties.
    #[must_use]
    pub fn properties_utility_pane(&self) -> UtilityPane {
        self.imp().properties_utility_pane.get()
    }

    /// Opens `folder` in the window's folder pane, in place of the one it
    /// had.
    pub fn open_folder(&self, folder: &gio::File) {
        self.imp().folder_pane.set_folder(Some(folder));
        self.imp().folder_utility_pane.set_open(true);
    }

    /// Asks for a folder, and opens it in the pane.
    pub async fn choose_folder(&self) {
        let dialog = gtk::FileDialog::new();
        dialog.set_title(&crate::messages::translated(messages::OPEN_FOLDER));
        if let Some(folder) = self.imp().folder_pane.folder() {
            dialog.set_initial_folder(Some(&folder));
        }
        if let Ok(folder) = dialog.select_folder_future(Some(self)).await {
            self.open_folder(&folder);
        }
    }

    /// Follows the tab view: the visible page, the empty state, closing,
    /// tabs moving between windows, and the tab menu. The session follows
    /// the tabs' documents itself, through the window's state.
    fn follow_tab_view(&self) {
        let tab_view = &self.imp().tab_view;
        tab_view.connect_selected_page_notify(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |_| window.visible_page_changed()
        ));
        tab_view.connect_n_pages_notify(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |tab_view| {
                window
                    .imp()
                    .stack
                    .set_visible_child_name(if tab_view.n_pages() > 0 {
                        "pages"
                    } else {
                        "empty"
                    });
                window.update_actions();
            }
        ));
        tab_view.connect_close_page(glib::clone!(
            #[weak(rename_to = window)]
            self,
            #[upgrade_or]
            glib::Propagation::Proceed,
            move |tab_view, tab| window.close_page_requested(tab_view, tab)
        ));
        tab_view.connect_page_detached(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |_, tab, _| {
                let Ok(page) = tab.child().downcast::<Page>() else {
                    return;
                };
                window.unwatch(&page);
            }
        ));
        tab_view.connect_page_attached(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |_, tab, _| {
                let Ok(page) = tab.child().downcast::<Page>() else {
                    return;
                };
                window.watch(&page);
            }
        ));
        tab_view.connect_create_window(glib::clone!(
            #[weak(rename_to = window)]
            self,
            #[upgrade_or]
            None,
            move |_| {
                let created = window.windows()?.empty_window();
                created.present();
                Some(created.tab_view())
            }
        ));
        tab_view.connect_setup_menu(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |tab_view, tab| {
                // The tab menu acts on the tab it was opened on.
                if let Some(tab) = tab {
                    tab_view.set_selected_page(tab);
                }
                window.update_actions();
            }
        ));
    }

    /// The menu's zoom row: out, the level, in (upstream's custom item).
    fn zoom_box(&self) -> gtk::Box {
        let zoom = gtk::Box::builder()
            .spacing(12)
            .margin_start(18)
            .margin_end(18)
            .homogeneous(true)
            .build();
        zoom.add_css_class("zoom-box");
        let out = gtk::Button::builder()
            .icon_name("zoom-out-symbolic")
            .action_name("page.zoom-out")
            .tooltip_text(crate::messages::translated(messages::ZOOM_OUT.message()))
            .build();
        out.add_css_class("flat");
        out.add_css_class("circular");
        out.update_property(&[gtk::accessible::Property::Label(
            &crate::messages::translated(messages::ZOOM_OUT_NAME),
        )]);
        let level = gtk::Button::builder()
            .action_name("page.zoom-one")
            .tooltip_text(crate::messages::translated(messages::RESET_ZOOM.message()))
            .build();
        level.add_css_class("flat");
        level.set_child(Some(self.imp().zoom_label()));
        let into = gtk::Button::builder()
            .icon_name("zoom-in-symbolic")
            .action_name("page.zoom-in")
            .tooltip_text(crate::messages::translated(messages::ZOOM_IN.message()))
            .build();
        into.add_css_class("flat");
        into.add_css_class("circular");
        into.update_property(&[gtk::accessible::Property::Label(
            &crate::messages::translated(messages::ZOOM_IN_NAME),
        )]);
        zoom.append(&out);
        zoom.append(&level);
        zoom.append(&into);
        zoom
    }

    /// Follows the session: its recent documents in the open popover.
    fn bind_session(&self, session: &Session) {
        let imp = self.imp();
        imp.open_popover().set_property("model", session.recents());
        // What the folder pane shows is the person's, for every window.
        for (key, property) in [
            (keys::FOLDER_SHOW_HIDDEN, "show-hidden"),
            (keys::FOLDER_SHOW_IGNORED, "show-ignored"),
        ] {
            session
                .settings()
                .bind(key, &*imp.folder_pane, property)
                .build();
        }
        // The status bar carries the Vim command and mode, so it is shown
        // with Vim's keys alone (upstream's `update_keybindings_cb`).
        session
            .settings()
            .bind(keys::KEYBINDINGS, imp.statusbar(), "visible")
            .get()
            .mapping(|value, _| {
                let keybindings = value.str().and_then(settings::by_nick::<Keybindings>);
                Some((keybindings == Some(Keybindings::Vim)).to_value())
            })
            .build();
    }

    /// The visible page changed: the title, the properties, the status
    /// bar, the zoom level and the enabled actions follow it.
    fn visible_page_changed(&self) {
        let imp = self.imp();
        for binding in imp.page_bindings.take() {
            binding.unbind();
        }
        for (object, handler) in imp.page_handlers.take() {
            object.disconnect(handler);
        }
        let page = imp
            .tab_view
            .selected_page()
            .and_then(|tab| tab.child().downcast::<Page>().ok());
        imp.visible_page.replace(page.clone());
        self.notify_visible_page();
        imp.statusbar().bind_page(page.as_ref());
        self.insert_action_group("settings", None::<&gio::ActionGroup>);
        self.insert_action_group(page::GROUP, None::<&gio::ActionGroup>);
        let Some(page) = page else {
            imp.title
                .set_label(&crate::messages::translated(messages::TEXT_EDITOR));
            imp.subtitle.set_label("");
            imp.is_modified.set_visible(false);
            imp.indicator.set_visible(false);
            self.set_title(Some(&crate::messages::translated(messages::TEXT_EDITOR)));
            self.update_actions();
            return;
        };
        imp.page_bindings.replace(vec![
            page.bind_property("title", &*imp.title, "label")
                .sync_create()
                .build(),
            page.bind_property("subtitle", &*imp.subtitle, "label")
                .sync_create()
                .build(),
            page.bind_property("is-modified", &*imp.is_modified, "visible")
                .sync_create()
                .build(),
            page.view()
                .bind_property("zoom-label", imp.zoom_label(), "label")
                .sync_create()
                .build(),
        ]);
        let settings = gio::SimpleActionGroup::new();
        for name in [
            "wrap-text",
            "show-line-numbers",
            "show-right-margin",
            "show-map",
            "highlight-current-line",
            "auto-indent",
            "insert-spaces-instead-of-tabs",
        ] {
            settings.add_action(&gio::PropertyAction::new(name, &page.page_settings(), name));
        }
        self.insert_action_group("settings", Some(&settings));
        self.insert_action_group(page::GROUP, Some(&page.action_group()));
        // Weak both ways: the page and its document are the page's, and the
        // window disconnects these when the page changes or it goes away.
        let mut handlers = Vec::new();
        for name in ["title", "subtitle", "is-modified"] {
            handlers.push((
                page.clone().upcast::<glib::Object>(),
                page.connect_notify_local(
                    Some(name),
                    glib::clone!(
                        #[weak(rename_to = window)]
                        self,
                        move |page, _| window.update_title(page)
                    ),
                ),
            ));
        }
        let document = page.document();
        for name in ["read-only", "file"] {
            handlers.push((
                document.clone().upcast::<glib::Object>(),
                document.connect_notify_local(
                    Some(name),
                    glib::clone!(
                        #[weak(rename_to = window)]
                        self,
                        #[weak]
                        page,
                        move |_, _| window.update_title(&page)
                    ),
                ),
            ));
        }
        imp.page_handlers.replace(handlers);
        self.update_title(&page);
        self.update_actions();
    }

    /// The window's title, the indicator and the tooltips from `page`.
    fn update_title(&self, page: &Page) {
        let imp = self.imp();
        let document = page.document();
        let title = page.title();
        let subtitle = page.subtitle();
        // "%s (%s) - Text Editor": the title and where it lies.
        self.set_title(Some(&filled(messages::WINDOW_TITLE, &[&title, &subtitle])));
        let read_only = document.read_only();
        let administrator = document.is_administrator();
        imp.indicator.set_visible(read_only || administrator);
        if administrator {
            imp.indicator.set_icon_name(Some(ADMINISTRATOR_ICON));
        } else if read_only {
            imp.indicator
                .set_icon_name(Some("changes-prevent-symbolic"));
        }
        // Upstream's `title_query_tooltip_cb`: where the file lies, as plain
        // text; a draft lies nowhere, and its title has no tooltip.
        let tip = location(&document);
        imp.title.set_tooltip_text(tip.as_deref());
        imp.subtitle.set_tooltip_text(tip.as_deref());
    }

    /// Enables the window's actions on its tabs while there are tabs to act
    /// on, and the fullscreen ones as they apply. The visible page's own
    /// actions are its group's (`Page::update_actions`).
    fn update_actions(&self) {
        let has_page = self.visible_page().is_some();
        let several = self.imp().tab_view.n_pages() > 1;
        for name in ["win.close-other-pages", "page.move-to-new-window"] {
            self.action_set_enabled(name, several);
        }
        self.action_set_enabled("win.close-current-page", has_page);
        let fullscreen = self.is_fullscreen();
        self.action_set_enabled("win.fullscreen", !fullscreen);
        self.action_set_enabled("win.unfullscreen", fullscreen);
    }

    /// A tab asks to close: a page with unsaved changes asks the person
    /// first.
    fn close_page_requested(
        &self,
        tab_view: &adw::TabView,
        tab: &adw::TabPage,
    ) -> glib::Propagation {
        let Ok(page) = tab.child().downcast::<Page>() else {
            tab_view.close_page_finish(tab, true);
            return glib::Propagation::Stop;
        };
        if !page.is_modified() {
            self.page_closing(&page);
            tab_view.close_page_finish(tab, true);
            return glib::Propagation::Stop;
        }
        // Weak across the question: a window closed meanwhile, and its
        // page, go. The page saves itself not until the answer is done.
        page.hold_autosave();
        let asked = save_changes::ask(self, &[page.document()]);
        let window = self.downgrade();
        let tab = tab.downgrade();
        let page = page.downgrade();
        glib::spawn_future_local(async move {
            let answer = asked.await;
            if let Some(page) = page.upgrade() {
                Self::page_answered(&window, &tab, &page, answer).await;
                page.release_autosave();
            }
        });
        glib::Propagation::Stop
    }

    /// The person answered the question before `page`'s tab closes: the
    /// page is saved if left checked, or its changes dropped, and the tab
    /// closes, unless the person cancelled, the save failed, or the text
    /// changed again once the save had written it. The page takes no edit
    /// while it saves, once a read or save that ran has ended; it is held
    /// while it saves itself, and the window and the tab are upgraded after
    /// the save.
    async fn page_answered(
        window: &glib::WeakRef<Self>,
        tab: &glib::WeakRef<adw::TabPage>,
        page: &Page,
        answer: Answer,
    ) {
        let saved = matches!(&answer, Answer::Save(chosen) if chosen.contains(&page.document()));
        let close = match answer {
            Answer::Cancel => false,
            Answer::Discard | Answer::Save(_) if saved => {
                page.document().until_idle().await;
                page.set_sensitive(false);
                let written = page.save_on_closing().await;
                page.set_sensitive(true);
                written && !page.is_modified()
            }
            Answer::Discard | Answer::Save(_) => true,
        };
        if close && !saved {
            page.document().set_modified(false);
            // The person answered Discard: the question was the asking.
            page.document()
                .discard_draft(Ending::Confirmed(Confirmation::given()));
        }
        if let (Some(window), Some(tab)) = (window.upgrade(), tab.upgrade()) {
            if close {
                window.page_closing(page);
            }
            window.imp().tab_view.close_page_finish(&tab, close);
        }
    }

    /// Follows whether `page`, now one of the window's, is modified.
    fn watch(&self, page: &Page) {
        let handler = page.connect_notify_local(
            Some("is-modified"),
            glib::clone!(
                #[weak(rename_to = window)]
                self,
                move |_, _| window.update_inhibit()
            ),
        );
        self.imp()
            .page_watches
            .borrow_mut()
            .push((page.clone(), handler));
        self.update_inhibit();
    }

    /// No longer follows `page`, which left the window.
    fn unwatch(&self, page: &Page) {
        let (left, kept): (Vec<_>, Vec<_>) = self
            .imp()
            .page_watches
            .take()
            .into_iter()
            .partition(|(watched, _)| watched == page);
        self.imp().page_watches.replace(kept);
        for (watched, handler) in left {
            watched.disconnect(handler);
        }
        self.update_inhibit();
    }

    /// Holds the session's end off while a page of the window is modified,
    /// and lets it go when none is (upstream's
    /// `editor_window_update_inhibit`, on the kit's inhibitor, R23.15): the
    /// end of the session then asks before the desktop ends. A window of no
    /// application asks no one.
    fn update_inhibit(&self) {
        let imp = self.imp();
        let modified = self.pages().iter().any(Page::is_modified);
        if !modified {
            imp.inhibition.replace(None);
        } else if imp.inhibition.borrow().is_none()
            && let Some(application) = GtkWindowExt::application(self)
        {
            imp.inhibition.replace(Some(Inhibitor::hold(
                &application,
                Some(self),
                Reason::Unsaved,
                &crate::messages::translated(messages::UNSAVED_DOCUMENTS),
            )));
        }
    }

    /// A page is about to close: the session remembers its document for
    /// reopening.
    fn page_closing(&self, page: &Page) {
        if let Some(session) = self.session() {
            session.document_closed(&page.document());
        }
    }

    /// Asks about the window's unsaved documents, then closes it unless the
    /// person cancelled or a save failed. Until then a further close request
    /// asks nothing: one question, and one round of saves, at a time. Weak
    /// across the question: a window destroyed meanwhile, and its pages, go.
    fn close_after_asking(&self) {
        self.imp().answering.set(true);
        let pages: Vec<Page> = self.pages().into_iter().filter(Page::is_modified).collect();
        let documents: Vec<Document> = pages.iter().map(Page::document).collect();
        // The pages save themselves not until the answer is done.
        pages.iter().for_each(Page::hold_autosave);
        let asked = save_changes::ask(self, &documents);
        let window = self.downgrade();
        let pages: Vec<glib::WeakRef<Page>> = pages.iter().map(ObjectExt::downgrade).collect();
        glib::spawn_future_local(async move {
            let answer = asked.await;
            let pages: Vec<Page> = pages.iter().filter_map(glib::WeakRef::upgrade).collect();
            let answered = Self::close_answered(&window, &pages, answer).await;
            pages.iter().for_each(Page::release_autosave);
            if let Some(window) = window.upgrade() {
                window.imp().answering.set(false);
                if answered {
                    // A page modified since the answer is asked about again.
                    let settled = !window.pages().iter().any(Page::is_modified);
                    window.imp().closing.set(settled);
                    window.close();
                }
            }
        });
    }

    /// The person answered the question before the window closes: its
    /// `pages` with unsaved changes left checked are saved, and once every
    /// one is, the changes of the others are dropped and the window is to
    /// close.
    /// The person cancelling, or a save failing, keeps every page as it is,
    /// the unchecked ones with their changes and drafts too: the window
    /// stays open.
    ///
    /// The answer stands for the text as it was: the pages take no edit
    /// while they are saved, once a read or save that ran has ended; an
    /// unchecked page whose text changed or was read again meanwhile keeps
    /// it, and a page modified once the saves end -- that one, or another
    /// -- is asked about again, as any closing asks. The pages are held
    /// while they save themselves; the window is upgraded after the saves.
    ///
    /// Whether the window is to close: false where it stays.
    async fn close_answered(window: &glib::WeakRef<Self>, pages: &[Page], answer: Answer) -> bool {
        let chosen = match answer {
            Answer::Cancel => return false,
            Answer::Discard => Vec::new(),
            Answer::Save(chosen) => chosen,
        };
        let (saved, dropped): (Vec<&Page>, Vec<&Page>) = pages
            .iter()
            .partition(|page| chosen.contains(&page.document()));
        let answered: Vec<(&Page, u64)> = dropped
            .into_iter()
            .map(|page| (page, page.document().revision()))
            .collect();
        for page in &saved {
            page.document().until_idle().await;
        }
        Self::set_pages_editable(window, false);
        let mut written = true;
        for page in saved {
            written = page.save_on_closing().await;
            if !written {
                break;
            }
        }
        Self::set_pages_editable(window, true);
        if !written {
            return false;
        }
        for (page, revision) in answered {
            let document = page.document();
            if document.revision() == revision {
                document.set_modified(false);
                // Left unchecked: the question said its changes go.
                document.discard_draft(Ending::Confirmed(Confirmation::given()));
            }
        }
        true
    }

    /// Lets the window's pages take edits again, or not while they are
    /// saved before the window closes.
    fn set_pages_editable(window: &glib::WeakRef<Self>, editable: bool) {
        if let Some(window) = window.upgrade() {
            window.imp().tab_view.set_sensitive(editable);
        }
    }

    /// Where the window is the last of a kept session, has the session
    /// written as ended, the drafts of its pages first, before the window
    /// goes, and closes it once both are kept; where either cannot be, the
    /// window stays and an alert in it says what was not kept -- nothing of
    /// the person's goes unkept with the window. A page changed while the
    /// session was written is asked about as any closing asks. Whether the
    /// window stays for it; not where it was written already, nor for a
    /// window of no kept session, nor one not its last.
    fn writes_before_closing(&self) -> bool {
        let imp = self.imp();
        if imp.written.replace(false) {
            return false;
        }
        let Some(windows) = self.windows() else {
            return false;
        };
        let Some(writing) = windows.closing_last(self) else {
            return false;
        };
        imp.answering.set(true);
        // Held until its session is written: the last window stays so long.
        let window = self.clone();
        glib::spawn_future_local(async move {
            let kept = writing.await;
            window.imp().answering.set(false);
            match kept {
                Ok(()) if window.pages().iter().any(Page::is_modified) => {
                    // The answer given before stands for the text as it was
                    // then: the closing asks again.
                    window.imp().closing.set(false);
                    windows.session().closing_undone();
                    window.close();
                }
                Ok(()) => {
                    window.imp().written.set(true);
                    window.close();
                }
                Err(unkept) => {
                    window.imp().closing.set(false);
                    windows.say_unkept_over(&window, &unkept);
                }
            }
        });
        true
    }

    /// The window closes: the application's windows, and the session, let
    /// it go.
    fn closed(&self) {
        if let Some(windows) = self.windows() {
            windows.window_closed(self);
        }
    }

    /// In fullscreen, the header bar and tabs hide, and come back when the
    /// pointer reaches the top (upstream's `EditorFullscreenBox`).
    fn fullscreen_changed(&self) {
        let imp = self.imp();
        let fullscreen = self.is_fullscreen();
        imp.restore_button.set_visible(fullscreen);
        imp.toolbar.set_reveal_top_bars(!fullscreen);
        imp.toolbar.set_extend_content_to_top_edge(fullscreen);
        let motion = imp.fullscreen_motion.get_or_init(|| {
            let motion = gtk::EventControllerMotion::new();
            let hide: std::rc::Rc<std::cell::RefCell<Option<glib::SourceId>>> =
                std::rc::Rc::default();
            motion.connect_motion(glib::clone!(
                #[weak(rename_to = window)]
                self,
                move |_, _, y| {
                    if !window.is_fullscreen() {
                        return;
                    }
                    let imp = window.imp();
                    let height = f64::from(imp.header_bar.height()) * 2.0;
                    let reveal =
                        y <= REVEAL_DISTANCE || (imp.toolbar.reveals_top_bars() && y <= height);
                    if let Some(source) = hide.borrow_mut().take() {
                        source.remove();
                    }
                    if reveal {
                        imp.toolbar.set_reveal_top_bars(true);
                    } else if imp.toolbar.reveals_top_bars()
                        && !imp.primary_menu.is_active()
                        && !imp.open_button.is_active()
                    {
                        let weak = window.downgrade();
                        let cell = hide.clone();
                        hide.replace(Some(glib::timeout_add_local_once(HIDE_DELAY, move || {
                            cell.replace(None);
                            if let Some(window) = weak.upgrade()
                                && window.is_fullscreen()
                            {
                                window.imp().toolbar.set_reveal_top_bars(false);
                            }
                        })));
                    }
                }
            ));
            self.add_controller(motion.clone());
            motion
        });
        motion.set_propagation_phase(if fullscreen {
            gtk::PropagationPhase::Capture
        } else {
            gtk::PropagationPhase::None
        });
        self.update_actions();
    }

    /// Files dropped on the window open in it (upstream's
    /// `src/editor-window-dnd.c`).
    fn set_up_drop(&self) {
        let target = gtk::DropTarget::new(
            gtk::gdk::FileList::static_type(),
            gtk::gdk::DragAction::COPY,
        );
        target.connect_drop(glib::clone!(
            #[weak(rename_to = window)]
            self,
            #[upgrade_or]
            false,
            move |_, value, _, _| {
                let Ok(files) = value.get::<gtk::gdk::FileList>() else {
                    return false;
                };
                let Some(windows) = window.windows() else {
                    return false;
                };
                for file in files.files() {
                    windows.open(&window, &file, None);
                }
                true
            }
        ));
        self.imp().tab_view.add_controller(target);
    }

    /// Shows the open popover with its search focused.
    pub fn focus_search(&self) {
        self.imp().open_button.popup();
    }

    /// The primary menu's model.
    #[must_use]
    pub fn primary_menu_model(&self) -> gio::MenuModel {
        self.imp().primary_menu_model.get()
    }

    /// The primary menu's section of the actions apps offer on the file
    /// shown.
    pub(crate) fn file_actions_section(&self) -> gio::Menu {
        self.imp().file_actions_section.get()
    }

    /// Shows `text` in a toast over the window.
    pub(crate) fn toast(&self, text: &str) {
        self.imp().toasts.add_toast(adw::Toast::new(text));
    }

    /// Shows the primary menu, closing the tabs' overview, which covers
    /// the header and has no menu of its own.
    pub fn show_primary_menu(&self) {
        let imp = self.imp();
        imp.tab_overview.set_open(false);
        imp.primary_menu.popup();
    }

    /// Shows the preferences over the window, their sample in the visible
    /// document's language (the kit's `app.preferences`).
    pub fn show_preferences(&self) {
        if let Some(session) = self.session() {
            let language = self
                .visible_page()
                .and_then(|page| page.document().language());
            crate::preferences::show(self, &session.settings(), language.as_ref());
        }
    }

    /// Asks for files to open, and opens them, each in the encoding chosen.
    pub async fn open_files(&self) {
        let dialog = gtk::FileDialog::new();
        if let Some(directory) = self
            .visible_page()
            .and_then(|page| page.document().file())
            .and_then(|file| file.parent())
        {
            dialog.set_initial_folder(Some(&directory));
        }
        let Ok((files, encoding)) = dialog.open_multiple_text_files_future(Some(self)).await else {
            return;
        };
        let Some(windows) = self.windows() else {
            return;
        };
        let encoding =
            (!encoding.is_empty() && encoding != "automatic").then(|| encoding.to_string());
        for file in files.iter::<gio::File>().flatten() {
            windows.open(self, &file, encoding.as_deref());
        }
    }
}

/// The themed icon `name`.
fn icon(name: &str) -> gio::Icon {
    gio::ThemedIcon::new(name).upcast()
}

/// Where `document`'s file lies, as upstream's tooltips say it: a local
/// file's path, another's address unescaped; nothing for a draft, or for an
/// address that does not unescape (upstream's `g_uri_unescape_string`
/// gives none for an escaped NUL).
fn location(document: &Document) -> Option<String> {
    let file = document.file()?;
    match file.path().filter(|_| file.is_native()) {
        Some(path) => Some(path.to_string_lossy().into_owned()),
        None => glib::Uri::unescape_string(file.uri().as_str(), None::<&str>).map(String::from),
    }
}

/// What the tab's tooltip says of `page` (upstream's
/// `buffer_notify_file_cb`): where its file lies, or a draft's title. A
/// tab's tooltip is Pango markup: the text is escaped, so that a name
/// holding `&` or `<` is shown as it is, not refused as broken markup.
fn tab_tooltip(page: &Page) -> String {
    let document = page.document();
    let shown = if document.file().is_some() {
        location(&document).unwrap_or_default()
    } else {
        page.title()
    };
    glib::markup_escape_text(&shown).to_string()
}

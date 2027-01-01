// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `console`: `src/kgx-window.c`, `src/kgx-pages.c`, `src/kgx-close-dialog.c`; ported to
//! Rust, the header coloured by one status at a time, the commands listed by the host's service.
//!
//! The window: its tabs, the header that shows the selected tab's title,
//! directory and status, and the questions before a running command is
//! closed (upstream's `KgxWindow` and `KgxPages`, `src/kgx-window.c`,
//! `src/kgx-pages.c`, and `KgxCloseDialog`, `src/kgx-close-dialog.c`).
//!
//! The header takes the colour of the selected tab's status, one at a
//! time: another machine, then a container, then root's rights, the order
//! of upstream's icon ([`Status::indicator`]); upstream's stylesheet let
//! its classes overlap and the last rule win, the container over the
//! machine over the rights. The tab shows the same indicator as its icon.
//!
//! A tab closes as its shell ends, unless it ran a command; the window
//! closes with its last tab. Before a tab or the window is closed while a
//! command runs beside the shell, the host's service lists the commands,
//! and the dialog shows them.

mod imp;

use std::path::PathBuf;

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_console_model::status::{Indicator, Status};
use atomos_desktop_kit::label;
use atomos_desktop_kit::numbers;
use atomos_quantity_notation::Share;

use crate::messages::{self, counted, translated};
use crate::tab::Tab;

glib::wrapper! {
    /// A window of the Console.
    pub struct Window(ObjectSubclass<imp::Window>)
        @extends adw::ApplicationWindow, gtk::ApplicationWindow, gtk::Window, gtk::Widget,
        @implements gio::ActionGroup, gio::ActionMap, gtk::Accessible, gtk::Buildable,
            gtk::ConstraintTarget, gtk::Native, gtk::Root, gtk::ShortcutManager;
}

/// The CSS class of each indicator on the window, as the stylesheet
/// tints the header.
const CLASSES: [(Indicator, &str); 3] = [
    (Indicator::Privileged, "privileged"),
    (Indicator::Remote, "remote"),
    (Indicator::Container, "container"),
];

/// The window's class while the selected tab's bell rings: the kit's
/// flash of its header.
const BELL: &str = atomos_desktop_kit::motion::FLASH;

/// The icon of each indicator on a tab.
#[must_use]
pub const fn icon(indicator: Indicator) -> &'static str {
    match indicator {
        Indicator::Privileged => "status-privileged-symbolic",
        Indicator::Remote => "status-remote-symbolic",
        Indicator::Container => "status-playbox-symbolic",
    }
}

/// The tab's icon where no indicator holds.
pub const REGULAR: &str = "status-regular-symbolic";

/// The icon of a tab whose bell rings.
pub const RINGING: &str = "bell-outline-symbolic";

/// The number of the next tab's fallback title, counted across the
/// process from 1, as upstream's.
fn next_number() -> u32 {
    use std::sync::atomic::{AtomicU32, Ordering};
    static NEXT: AtomicU32 = AtomicU32::new(1);
    // Ordering: Relaxed -- a count whose own value is all that is read; the read-modify-write
    // alone yields distinct numbers, and no other data is published through it.
    NEXT.fetch_add(1, Ordering::Relaxed)
}

/// Installs the window's actions and the tab menu's.
fn actions(class: &mut <imp::Window as ObjectSubclass>::Class) {
    class.install_action("win.new-tab", None, |window, _, _| {
        let directory = window.directory();
        window.add_tab(directory, None, None);
    });
    class.install_action("win.new-window", None, |window, _, _| {
        if let Some(application) = window.application().and_downcast::<adw::Application>() {
            let directory = window.directory();
            let opened =
                Window::on_system_bus(&application, &window.settings(), &window.system_bus());
            opened.add_tab(directory, None, None);
            opened.present();
        }
    });
    class.install_action("win.close-tab", None, |window, _, _| {
        let view = window.imp().tab_view.get();
        if let Some(page) = view.selected_page() {
            view.close_page(&page);
        }
    });
    class.install_action("win.find", None, |window, _, _| {
        if let Some(tab) = window.selected_tab() {
            let bar = tab.search_bar();
            bar.set_search_mode(!bar.is_search_mode());
        }
    });
    class.install_action("win.toggle-fullscreen", None, |window, _, _| {
        window.set_fullscreened(!window.is_fullscreen());
    });
    class.install_action("win.fullscreen", None, |window, _, _| window.fullscreen());
    class.install_action("win.unfullscreen", None, |window, _, _| {
        window.unfullscreen();
    });
    class.install_action("tab.close", None, |window, _, _| {
        if let Some(page) = window.menu_page() {
            window.imp().tab_view.close_page(&page);
        }
    });
    class.install_action("tab.move-to-new-window", None, |window, _, _| {
        if let Some(page) = window.menu_page() {
            window.move_to_new_window(&page);
        }
    });
}

impl Window {
    /// A window of `application`, drawn as `settings` choose, without a
    /// tab yet: its tabs' service checked by the person's manager anchored
    /// on the system bus at its fixed place,
    /// [`atomos_dbus::address::SYSTEM_BUS`], never where a variable of the
    /// environment says.
    #[must_use]
    pub fn new(application: &adw::Application, settings: &gio::Settings) -> Self {
        Self::on_system_bus(application, settings, atomos_dbus::address::SYSTEM_BUS)
    }

    /// A window as [`Window::new`] makes it, its tabs' service checked by
    /// the person's manager anchored on the system bus at `system`: the
    /// one its window was given, or a test's own.
    #[must_use]
    pub fn on_system_bus(
        application: &adw::Application,
        settings: &gio::Settings,
        system: &str,
    ) -> Self {
        let window: Self = glib::Object::builder()
            .property("application", application)
            .property("settings", settings)
            .build();
        window.imp().system_bus.replace(system.to_owned());
        window
    }

    /// The system bus its tabs' service is checked on.
    #[must_use]
    pub fn system_bus(&self) -> String {
        self.imp().system_bus.borrow().clone()
    }

    /// The tabs.
    #[must_use]
    pub fn tab_view(&self) -> adw::TabView {
        self.imp().tab_view.get()
    }

    /// The selected tab.
    #[must_use]
    pub fn selected_tab(&self) -> Option<Tab> {
        self.imp()
            .tab_view
            .selected_page()
            .and_then(|page| page.child().downcast::<Tab>().ok())
    }

    /// Every tab, in order.
    #[must_use]
    pub fn tabs(&self) -> Vec<Tab> {
        let view = self.imp().tab_view.get();
        (0..view.n_pages())
            .filter_map(|index| view.nth_page(index).child().downcast::<Tab>().ok())
            .collect()
    }

    /// The directory of the selected tab's shell, where it is known.
    #[must_use]
    pub fn directory(&self) -> Option<PathBuf> {
        self.selected_tab().and_then(|tab| tab.directory())
    }

    /// Opens a tab, selects it and starts its shell in `directory`, or
    /// `command` in place of the shell, titled `title` until its program
    /// sets one.
    pub fn add_tab(
        &self,
        directory: Option<PathBuf>,
        command: Option<Vec<String>>,
        title: Option<&str>,
    ) -> Tab {
        let initial = title
            .map(str::to_owned)
            .or_else(|| self.selected_tab().map(|tab| tab.title()));
        let tab = Tab::new(
            &self.settings(),
            next_number(),
            initial.as_deref(),
            command.is_none(),
        );
        let page = self.imp().tab_view.append(&tab);
        follow_page(&page, &tab);
        self.imp().tab_view.set_selected_page(&page);
        if let Some(connection) = self
            .application()
            .and_then(|application| application.dbus_connection())
        {
            tab.start(&connection, &self.system_bus(), directory, command);
        }
        tab.grab_focus();
        tab
    }

    /// The window's own setup: the menu, the tab view's signals, the title
    /// and the header's status, the zoom's level.
    fn setup(&self) {
        self.menu();
        self.tabs_followed();
        self.connect_fullscreened_notify(Window::fullscreen_actions);
        self.fullscreen_actions();
        let settings = self.settings();
        settings.connect_changed(
            Some(crate::settings::keys::FONT_SCALE),
            glib::clone!(
                #[weak(rename_to = window)]
                self,
                move |_, _| window.zoom_level()
            ),
        );
        self.zoom_level();
        self.follow_selected();
    }

    /// The primary menu: its zoom row.
    fn menu(&self) {
        let imp = self.imp();
        imp.primary_popover.add_child(&imp.zoom_row.get(), "zoom");
    }

    /// The tab view's and the overview's signals.
    fn tabs_followed(&self) {
        let imp = self.imp();
        let view = imp.tab_view.get();
        view.set_default_icon(&gio::ThemedIcon::new(REGULAR));
        // Ctrl+Home and Ctrl+End, with Shift or without, are the
        // terminal's (upstream's).
        view.remove_shortcuts(
            adw::TabViewShortcuts::CONTROL_HOME
                | adw::TabViewShortcuts::CONTROL_END
                | adw::TabViewShortcuts::CONTROL_SHIFT_HOME
                | adw::TabViewShortcuts::CONTROL_SHIFT_END,
        );
        view.connect_setup_menu(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |_, page| {
                window.imp().menu_page.replace(page.cloned());
            }
        ));
        view.connect_close_page(glib::clone!(
            #[weak(rename_to = window)]
            self,
            #[upgrade_or]
            glib::Propagation::Proceed,
            move |_, page| {
                window.confirm_close_page(page);
                glib::Propagation::Stop
            }
        ));
        view.connect_create_window(glib::clone!(
            #[weak(rename_to = window)]
            self,
            #[upgrade_or]
            None,
            move |_| window.torn_off()
        ));
        view.connect_n_pages_notify(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |view| {
                if view.n_pages() == 0 && !window.imp().tab_overview.is_open() {
                    window.imp().closing.set(true);
                    window.close();
                }
            }
        ));
        view.connect_selected_page_notify(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |view| {
                if let Some(page) = view.selected_page() {
                    page.set_needs_attention(false);
                }
                window.follow_selected();
            }
        ));
    }

    /// The tabs of a window of their own, where a tab dragged out of this
    /// one goes: the same settings, shown.
    #[must_use]
    pub fn torn_off(&self) -> Option<adw::TabView> {
        let application = self.application().and_downcast::<adw::Application>()?;
        let opened = Window::on_system_bus(&application, &self.settings(), &self.system_bus());
        opened.present();
        Some(opened.tab_view())
    }

    /// The page of a tab the overview's New Tab opens, in the selected
    /// tab's directory.
    #[must_use]
    pub fn overview_tab(&self) -> adw::TabPage {
        let directory = self.directory();
        let tab = self.add_tab(directory, None, None);
        self.imp().tab_view.page(&tab)
    }

    /// Enables Fullscreen or Leave Fullscreen, as the window is.
    fn fullscreen_actions(&self) {
        let fullscreen = self.is_fullscreen();
        self.action_set_enabled("win.fullscreen", !fullscreen);
        self.action_set_enabled("win.unfullscreen", fullscreen);
    }

    /// Shows the zoom's level in the primary menu.
    fn zoom_level(&self) {
        let scale = atomos_console_model::zoom::Scale::of(
            self.settings().double(crate::settings::keys::FONT_SCALE),
        );
        // The one writer of a share (§5d rule 55), in the person's language.
        #[expect(
            clippy::disallowed_methods,
            reason = "the zoom level's button shows the scale, a value and no command (ci/owners.tsv)"
        )]
        self.imp()
            .zoom_level
            .set_label(&Share::whole(f64::from(scale.percent())).written(&numbers::notation()));
    }

    /// Follows the selected tab: its title and directory in the header, its
    /// status in the header's colour, its bell, its search.
    fn follow_selected(&self) {
        let imp = self.imp();
        for binding in imp.following.take() {
            binding.unbind();
        }
        for (tab, handler) in imp.handlers.take() {
            tab.disconnect(handler);
        }
        let Some(tab) = self.selected_tab() else {
            self.titled(None);
            self.styled(None);
            return;
        };
        let bindings = vec![
            imp.find_button
                .bind_property("active", &tab.search_bar(), "search-mode-enabled")
                .bidirectional()
                .sync_create()
                .build(),
        ];
        imp.following.replace(bindings);
        let mut handlers = Vec::new();
        for property in ["title", "subtitle"] {
            handlers.push(tab.connect_notify_local(
                Some(property),
                glib::clone!(
                    #[weak(rename_to = window)]
                    self,
                    move |tab, _| window.titled(Some(tab))
                ),
            ));
        }
        for property in ["status", "ringing"] {
            handlers.push(tab.connect_notify_local(
                Some(property),
                glib::clone!(
                    #[weak(rename_to = window)]
                    self,
                    move |tab, _| window.styled(Some(tab))
                ),
            ));
        }
        imp.handlers.replace(
            handlers
                .into_iter()
                .map(|handler| (tab.clone(), handler))
                .collect(),
        );
        self.titled(Some(&tab));
        self.styled(Some(&tab));
        tab.grab_focus();
    }

    /// Shows `tab`'s title and directory as the window's.
    fn titled(&self, tab: Option<&Tab>) {
        let title = tab.map_or_else(|| translated(messages::CONSOLE, &[] as &[&str]), Tab::title);
        let subtitle = tab
            .map(Tab::subtitle)
            .filter(|subtitle| *subtitle != title)
            .unwrap_or_default();
        let header = self.imp().heading.get();
        header.set_title(&title);
        header.set_subtitle(&subtitle);
        self.set_title(Some(&title));
    }

    /// Tints the header as `tab`'s status asks, and rings its bell.
    fn styled(&self, tab: Option<&Tab>) {
        let indicator = tab.and_then(|tab| Status::from_bits(tab.status()).indicator());
        for (shown, class) in CLASSES {
            if indicator == Some(shown) {
                self.add_css_class(class);
            } else {
                self.remove_css_class(class);
            }
        }
        if tab.is_some_and(Tab::ringing) {
            self.add_css_class(BELL);
        } else {
            self.remove_css_class(BELL);
        }
    }

    /// The page the tab menu was opened for, else the selected one.
    fn menu_page(&self) -> Option<adw::TabPage> {
        self.imp()
            .menu_page
            .borrow()
            .clone()
            .or_else(|| self.imp().tab_view.selected_page())
    }

    /// Moves `page` into a window of its own.
    fn move_to_new_window(&self, page: &adw::TabPage) {
        let Some(application) = self.application().and_downcast::<adw::Application>() else {
            return;
        };
        let opened = Window::on_system_bus(&application, &self.settings(), &self.system_bus());
        let (width, height) = self.default_size();
        opened.set_default_size(width, height);
        self.imp()
            .tab_view
            .transfer_page(page, &opened.tab_view(), 0);
        opened.present();
    }

    /// Closes `page`, asking first where a command runs in it.
    fn confirm_close_page(&self, page: &adw::TabPage) {
        let view = self.imp().tab_view.get();
        let Ok(tab) = page.child().downcast::<Tab>() else {
            view.close_page_finish(page, true);
            return;
        };
        let connection = self
            .application()
            .and_then(|application| application.dbus_connection());
        glib::spawn_future_local(glib::clone!(
            #[weak(rename_to = window)]
            self,
            #[weak]
            page,
            #[weak]
            view,
            async move {
                let running = match connection {
                    Some(connection) => tab
                        .running(&connection)
                        .await
                        .map_or_default(|(_, running)| running),
                    None => Vec::new(),
                };
                let confirmed = running.is_empty()
                    || ask(
                        &window,
                        messages::CLOSE_TAB_HEADING,
                        messages::CLOSE_TAB_BODY,
                        &running,
                    )
                    .await;
                view.close_page_finish(&page, confirmed || tab.ended());
            }
        ));
    }

    /// Closes the window, asking first where a command runs in a tab.
    fn confirm_close(&self) {
        let connection = self
            .application()
            .and_then(|application| application.dbus_connection());
        let tabs = self.tabs();
        glib::spawn_future_local(glib::clone!(
            #[weak(rename_to = window)]
            self,
            async move {
                let mut running = Vec::new();
                if let Some(connection) = connection {
                    for tab in &tabs {
                        if let Some((_, commands)) = tab.running(&connection).await {
                            running.extend(commands);
                        }
                    }
                }
                let confirmed = running.is_empty()
                    || ask(
                        &window,
                        messages::CLOSE_WINDOW_HEADING,
                        messages::CLOSE_WINDOW_BODY,
                        &running,
                    )
                    .await;
                if confirmed {
                    window.imp().closing.set(true);
                    window.close();
                }
            }
        ));
    }
}

/// Binds `page` to what `tab` shows, once, wherever the page moves.
fn follow_page(page: &adw::TabPage, tab: &Tab) {
    tab.bind_property("title", page, "title")
        .sync_create()
        .build();
    tab.bind_property("tooltip", page, "tooltip")
        .sync_create()
        .build();
    tab.bind_property("subtitle", page, "keyword")
        .sync_create()
        .build();
    tab.bind_property("status", page, "icon")
        .transform_to(|_, bits: u32| {
            let name = Status::from_bits(bits).indicator().map_or(REGULAR, icon);
            Some(gio::ThemedIcon::new(name).upcast::<gio::Icon>())
        })
        .sync_create()
        .build();
    tab.bind_property("ringing", page, "indicator-icon")
        .transform_to(|_, ringing: bool| {
            Some(ringing.then(|| gio::ThemedIcon::new(RINGING).upcast::<gio::Icon>()))
        })
        .sync_create()
        .build();
    tab.connect_ringing_notify(glib::clone!(
        #[weak]
        page,
        move |tab| {
            if tab.ringing() && !page.is_selected() {
                page.set_needs_attention(true);
            }
        }
    ));
    // The page moves between windows with its tab: it closes in the view
    // it is in as the shell ends.
    tab.connect_ended_notify(glib::clone!(
        #[weak]
        page,
        move |tab| {
            if tab.ended()
                && tab.closes_on_exit()
                && let Some(view) = tab
                    .ancestor(adw::TabView::static_type())
                    .and_downcast::<adw::TabView>()
            {
                view.close_page(&page);
            }
        }
    ));
}

/// Asks over `window` whether to close what runs `running`, with
/// `heading` and `body`; whether the person chose to close.
async fn ask(
    window: &Window,
    heading: atomos_gettext::Message,
    body: atomos_gettext::Message,
    running: &[String],
) -> bool {
    let count = u64::try_from(running.len()).unwrap_or(u64::MAX);
    let dialog = adw::AlertDialog::new(
        Some(&translated(heading, &[] as &[&str])),
        Some(&counted(body, count, &[] as &[&str])),
    );
    label::add_responses(
        &dialog,
        &[("cancel", messages::CANCEL), ("close", messages::CLOSE)],
        |message| translated(message, &[] as &[&str]),
    );
    dialog.set_response_appearance("close", adw::ResponseAppearance::Destructive);
    dialog.set_close_response("cancel");
    dialog.set_default_response(Some("cancel"));
    let list = gtk::ListBox::builder()
        .selection_mode(gtk::SelectionMode::None)
        .css_classes(["boxed-list", "process-list"])
        .build();
    list.update_property(&[gtk::accessible::Property::Label(&translated(
        messages::PROCESS_LIST,
        &[] as &[&str],
    ))]);
    for command in running {
        let row = adw::ActionRow::builder()
            .title(glib::markup_escape_text(command).as_str())
            .css_classes(["monospace"])
            .build();
        list.append(&row);
    }
    dialog.set_extra_child(Some(&list));
    dialog.choose_future(Some(window)).await == "close"
}

#[gtk::template_callbacks]
impl Window {
    /// The tab the overview's New Tab asks for (its `create-tab`, bound
    /// in the window's template with the window as its object, so that no
    /// closure holds the window: R6.4).
    #[template_callback]
    fn overview_tab_created(&self, _overview: &adw::TabOverview) -> adw::TabPage {
        self.overview_tab()
    }
}

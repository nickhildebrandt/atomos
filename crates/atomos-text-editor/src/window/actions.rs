// SPDX-License-Identifier: GPL-3.0-or-later

//! The window's actions (GNOME Text Editor 51.0's
//! `src/editor-window-actions.c` and the actions of `src/editor-window.c`).
//! The visible page's own `page.*` actions are its group's, which the
//! window inserts while it shows the page (`crate::page::GROUP`); the
//! window's actions on its tabs named `page.*` here are found before them.
//! Each action's keys are in `src/keys.rs`.

use adw::prelude::*;
use adw::subclass::prelude::*;
use sourceview5::prelude::BufferExt as _;

use super::Window;
use crate::application::Windows;
use crate::page::Page;

/// Installs the window's actions on its class.
pub(super) fn install(class: &mut <super::imp::Window as ObjectSubclass>::Class) {
    class.install_action("session.new-draft", None, |window, _, _| {
        if let Some(windows) = window.windows() {
            windows.new_draft(window);
        }
    });
    class.install_action("win.open", None, |window, _, _| {
        let window = window.clone();
        glib::spawn_future_local(async move { window.open_files().await });
    });
    class.install_action(
        "win.close-page-or-window",
        None,
        |window, _, _| match window.imp().tab_view.selected_page() {
            Some(tab) => window.imp().tab_view.close_page(&tab),
            None => window.close(),
        },
    );
    install_on_selected(class, "win.close-current-page", |tabs, tab| {
        tabs.close_page(tab);
    });
    install_on_selected(class, "win.close-other-pages", |tabs, tab| {
        tabs.close_other_pages(tab);
    });
    class.install_action("win.undo-close-page", None, |window, _, _| {
        if let Some(windows) = window.windows() {
            windows.reopen_closed(window);
        }
    });
    class.install_action("win.fullscreen", None, |window, _, _| window.fullscreen());
    class.install_action("win.unfullscreen", None, |window, _, _| {
        window.unfullscreen();
    });
    class.install_action("win.toggle-fullscreen", None, |window, _, _| {
        if window.is_fullscreen() {
            window.unfullscreen();
        } else {
            window.fullscreen();
        }
    });
    class.install_action("win.toggle-properties", None, |window, _, _| {
        window.set_show_properties(!window.show_properties());
    });
    class.install_action("win.focus-search", None, |window, _, _| {
        window.focus_search();
    });
    class.install_action("win.show-primary-menu", None, |window, _, _| {
        window.show_primary_menu();
    });
    class.install_action("win.show-preferences", None, |window, _, _| {
        if let Some(session) = window.session() {
            let language = window
                .visible_page()
                .and_then(|page| page.document().language());
            crate::preferences::show(window, &session.settings(), language.as_ref());
        }
    });
    install_on_selected(class, "page.move-left", |tabs, tab| {
        tabs.reorder_backward(tab);
    });
    install_on_selected(class, "page.move-right", |tabs, tab| {
        tabs.reorder_forward(tab);
    });
    class.install_action("page.move-to-new-window", None, |window, _, _| {
        let (Some(windows), Some(page)) = (window.windows(), window.visible_page()) else {
            return;
        };
        move_to_new_window(window, &windows, &page);
    });
}

/// Installs the action `name`, which `act`s on the window's tabs and the
/// selected one; the window enables it only while a tab is selected.
fn install_on_selected(
    class: &mut <super::imp::Window as ObjectSubclass>::Class,
    name: &str,
    act: fn(&adw::TabView, &adw::TabPage),
) {
    class.install_action(name, None, move |window, _, _| {
        let tabs = &window.imp().tab_view;
        if let Some(tab) = tabs.selected_page() {
            act(tabs, &tab);
        }
    });
}

/// Moves `page` from `window` into a new window among `windows`.
fn move_to_new_window(window: &Window, windows: &Windows, page: &Page) {
    let created = windows.empty_window();
    let tab = window.imp().tab_view.page(page);
    window
        .imp()
        .tab_view
        .transfer_page(&tab, &created.tab_view(), 0);
    created.present();
    created.raise(page);
}

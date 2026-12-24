// SPDX-License-Identifier: GPL-3.0-or-later

//! The window's actions (GNOME Text Editor 51.0's
//! `src/editor-window-actions.c` and the actions of `src/editor-window.c`).
//! The visible page's own `page.*` actions are its group's, which the
//! window inserts while it shows the page (`crate::page::GROUP`); the
//! window's actions on its tabs named `page.*` here are found before them.
//! Each action's keys are in `src/keys.rs`.

use adw::prelude::*;
use adw::subclass::prelude::*;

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
    // Closing the current page is closing the page, or the window that has
    // none, as upstream's two actions share one handler; the window enables
    // the current page's only while it has one.
    for name in ["win.close-page-or-window", "win.close-current-page"] {
        class.install_action(name, None, |window, _, _| {
            match window.imp().tab_view.selected_page() {
                Some(tab) => window.imp().tab_view.close_page(&tab),
                None => window.close(),
            }
        });
    }
    // Every page but the selected one, each asked to close as it would be
    // alone; enabled while there are several.
    class.install_action("win.close-other-pages", None, |window, _, _| {
        let tabs = &window.imp().tab_view;
        let selected = tabs.selected_page();
        let others: Vec<adw::TabPage> = (0..tabs.n_pages())
            .map(|index| tabs.nth_page(index))
            .filter(|tab| Some(tab) != selected.as_ref())
            .collect();
        for tab in others {
            tabs.close_page(&tab);
        }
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
    class.install_action("win.open-folder", None, |window, _, _| {
        let window = window.clone();
        glib::spawn_future_local(async move { window.choose_folder().await });
    });
    class.install_action("win.toggle-folder", None, |window, _, _| {
        window.set_show_folder(!window.show_folder());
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
    class.install_action(
        crate::file_actions::ACTION,
        Some(glib::VariantTy::STRING),
        |window, _, target| {
            crate::file_actions::run(
                window,
                target.and_then(glib::Variant::str).unwrap_or_default(),
            );
        },
    );
    class.install_action("page.move-to-new-window", None, |window, _, _| {
        let (Some(windows), Some(page)) = (window.windows(), window.visible_page()) else {
            return;
        };
        move_to_new_window(window, &windows, &page);
    });
}

/// Gives `window` F10, the kit's Main Menu row, as `win.show-primary-menu`,
/// which opens the primary menu over the tabs' overview too. Taken as the
/// key goes down to the focus (the capture phase), before any binding of
/// a class: `GtkWindow`'s own F10 binding comes first among those, and over
/// the overview it takes the key and shows no menu.
pub(super) fn main_menu_key(window: &Window) {
    let controller = gtk::ShortcutController::new();
    controller.set_propagation_phase(gtk::PropagationPhase::Capture);
    controller.add_shortcut(gtk::Shortcut::new(
        Some(gtk::KeyvalTrigger::new(
            gtk::gdk::Key::F10,
            gtk::gdk::ModifierType::empty(),
        )),
        Some(gtk::NamedAction::new("win.show-primary-menu")),
    ));
    window.add_controller(controller);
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

// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `nautilus`: `src/nautilus-sidebar.c`; ported to Rust on the desktop
//! kit's sidebar.
//!
//! The sidebar's places: Recent, Starred, Home, the person's own folders
//! and the trash, then the drives mounted (GNOME Files's
//! `src/nautilus-sidebar.c`). Other Locations, bookmarks and the network
//! are later rows (roadmap M22.23); a drive is listed while mounted -- the
//! model reads which from the kernel's mount table, the program hears of a
//! change from GIO's mount monitor -- and unmounting and ejecting are the
//! udisks host-access profile's row.

use atomos_desktop_kit::sidebar::{Sidebar, SidebarItem, SidebarSection};
use atomos_files_model::drives::Drive;
use atomos_files_model::location::Location;

use crate::messages::{self, translated};
use crate::window::Window;

/// The person's own folders the sidebar lists after Starred, in the order
/// of GLib's user directories, with their icons: upstream lists them as
/// the bookmarks GTK makes of them, a later row of the port.
const OWN: [(glib::UserDirectory, &str); 5] = [
    (glib::UserDirectory::Documents, "folder-documents-symbolic"),
    (glib::UserDirectory::Downloads, "folder-download-symbolic"),
    (glib::UserDirectory::Music, "folder-music-symbolic"),
    (glib::UserDirectory::Pictures, "folder-pictures-symbolic"),
    (glib::UserDirectory::Videos, "folder-videos-symbolic"),
];

/// One place of the sidebar: its item, and where it goes.
#[derive(Debug, Clone)]
pub struct Place {
    /// What the sidebar shows.
    pub item: SidebarItem,
    /// Where it goes.
    pub location: Location,
}

/// Fills `sidebar` of `window` with its places and the drives, and follows
/// the drives as they come and go.
pub fn filled(window: &Window, sidebar: &Sidebar) {
    let places = SidebarSection::new();
    let own = fixed(&glib::home_dir());
    let count = own.len();
    for place in own {
        places.append(&place.item);
        window.places().borrow_mut().push(place);
    }
    sidebar.append(&places);
    let drives = SidebarSection::new();
    sidebar.append(&drives);
    window.keep_drives(drives, count);
    let monitor = gio_unix::MountMonitor::get();
    let handler = monitor.connect_mounts_changed(glib::clone!(
        #[weak]
        window,
        move |_| self::drives(&window)
    ));
    window.hold(&monitor, handler);
    sidebar.connect_activated(glib::clone!(
        #[weak]
        window,
        move |_, index| chosen(&window, index)
    ));
    sidebar.set_menu_model(Some(&window.place_menu()));
    window.set_menu_place(None);
    sidebar.connect_setup_menu(glib::clone!(
        #[weak]
        window,
        move |_, item| {
            let place = item.and_then(|item| {
                window
                    .places()
                    .borrow()
                    .iter()
                    .find(|place| &place.item == item)
                    .map(|place| place.location.clone())
            });
            window.set_menu_place(place);
        }
    ));
}

/// The places every sidebar starts with, for the home folder `home`.
#[must_use]
pub fn fixed(home: &std::path::Path) -> Vec<Place> {
    let mut places = vec![
        place(
            &translated(messages::HOME),
            &translated(messages::HOME_TOOLTIP),
            "user-home-symbolic",
            Location::Folder(home.to_path_buf()),
        ),
        place(
            &translated(messages::RECENT),
            &translated(messages::RECENT_TOOLTIP),
            "document-open-recent-symbolic",
            Location::Recent,
        ),
        place(
            &translated(messages::STARRED),
            &translated(messages::STARRED_TOOLTIP),
            "starred-symbolic",
            Location::Starred,
        ),
    ];
    for (directory, icon) in OWN {
        if let Some(folder) = glib::user_special_dir(directory).filter(|folder| folder != home) {
            let name = folder
                .file_name()
                .map_or_else(String::new, |name| name.to_string_lossy().into_owned());
            let tooltip = folder.to_string_lossy().into_owned();
            places.push(place(&name, &tooltip, icon, Location::Folder(folder)));
        }
    }
    places.push(place(
        &translated(messages::TRASH),
        &translated(messages::TRASH_TOOLTIP),
        "user-trash-symbolic",
        Location::Trash,
    ));
    places
}

/// A place named `title`, its tooltip and icon, going to `location`.
fn place(title: &str, tooltip: &str, icon: &str, location: Location) -> Place {
    let item = SidebarItem::new(title);
    item.set_tooltip(Some(tooltip));
    item.set_icon_name(Some(icon));
    Place { item, location }
}

/// Reads the drives mounted off the main thread, from the window's mount
/// table, and lists them in the sidebar's section of drives; the reading's
/// end is counted on the window ([`Window::drives_read`]).
pub fn drives(window: &Window) {
    let user = glib::user_name().to_string_lossy().into_owned();
    let home = glib::home_dir();
    let table = window.mount_table();
    glib::spawn_future_local(glib::clone!(
        #[weak]
        window,
        async move {
            let found = gio::spawn_blocking(move || {
                atomos_files_model::drives::listed(&table, &user, &home)
            })
            .await;
            // A table that cannot be read lists no drive.
            let found = found.ok().and_then(Result::ok).unwrap_or_default();
            if let Some((section, count)) = window.drive_section() {
                mounted(&window, &section, count, &found);
            }
            window.drives_read_ended();
        }
    ));
}

/// Lists `found` in `drives`, after the `count` places listed before
/// them, in place of the drives listed before.
pub fn mounted(window: &Window, drives: &SidebarSection, count: usize, found: &[Drive]) {
    let mut places = window.places().borrow_mut();
    places.truncate(count);
    drives.remove_all();
    for drive in found {
        let place = place(
            &drive.name,
            &drive.root.to_string_lossy(),
            "drive-removable-media-symbolic",
            Location::Folder(drive.root.clone()),
        );
        drives.append(&place.item);
        places.push(place);
    }
}

/// Goes to the place of the sidebar's item at `index`, and gives the
/// content its place back where the sidebar lies over it.
fn chosen(window: &Window, index: u32) {
    let location = window
        .places()
        .borrow()
        .get(usize::try_from(index).unwrap_or(usize::MAX))
        .map(|place| place.location.clone());
    if let (Some(location), Some(browser)) = (location, window.browser()) {
        browser.go(location);
        window.sidebar_chosen();
    }
}

/// Selects the sidebar's item of `place`: the place itself, or the drive
/// or own folder it lies in, the deepest first; none where none holds it.
pub fn marked(window: &Window, sidebar: &Sidebar, place: &Location) {
    let places = window.places().borrow();
    let depth = |location: &Location| match (location, place) {
        (Location::Folder(root), Location::Folder(folder)) if folder.starts_with(root) => {
            Some(root.components().count())
        }
        (location, place) if location == place => Some(usize::MAX),
        _ => None,
    };
    let best = places
        .iter()
        .enumerate()
        .filter_map(|(index, candidate)| depth(&candidate.location).map(|depth| (depth, index)))
        .max();
    let index = best
        .and_then(|(_, index)| u32::try_from(index).ok())
        .unwrap_or(gtk::INVALID_LIST_POSITION);
    if sidebar.selected() != index {
        sidebar.set_selected(index);
    }
}

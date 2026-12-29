// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The Console's own icons, compiled into the program as one GResource
//! (decision 0109): the status icons of GNOME Console
//! (`src/icons/scalable/status/`), in `data/resources/console.gresource`,
//! which GLib's compiler makes in the oracle test that holds it, and
//! `ATOMOS_BLESS=1` writes there.

use std::sync::Once;

/// Where its icons are, as GTK's icon theme looks a resource path through:
/// `scalable/status/<name>.svg` under it.
pub const ICONS: &str = atomos_namespace::reverse_domain_path!("Console", "icons");

/// Bytes aligned as GLib reads a resource in place.
#[repr(C, align(8))]
struct Aligned<T: ?Sized>(T);

/// The compiled resource.
static BUNDLE: &Aligned<[u8]> = &Aligned(*include_bytes!("../data/resources/console.gresource"));

/// Registers the resource with GIO, once per process.
///
/// # Errors
///
/// GLib's error where the bundle is not a resource, which the test of the
/// committed bundle rules out.
pub fn register() -> Result<(), glib::Error> {
    static REGISTERED: Once = Once::new();
    let resource = gio::Resource::from_data(&glib::Bytes::from_static(&BUNDLE.0))?;
    REGISTERED.call_once(|| gio::resources_register(&resource));
    Ok(())
}

/// Puts the resource's icons into the icon theme of every display open.
pub fn icons() {
    for display in gtk::gdk::DisplayManager::get().list_displays() {
        gtk::IconTheme::for_display(&display).add_resource_path(ICONS);
    }
}

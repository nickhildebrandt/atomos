// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The Weather's own icons, compiled into the program as one GResource
//! (decision 0109): GNOME Weather's pictures of the conditions, large
//! and small, the hourly view's symbol and the day parts' thermometer
//! (`data/icons/hicolor/scalable/status/`, which upstream installed into the
//! hicolor theme), in `data/resources/weather.gresource`, which GLib's
//! compiler makes in the oracle test that holds it, and `ATOMOS_BLESS=1`
//! writes there.

use std::sync::Once;

/// Where its icons are, as GTK's icon theme looks a resource path through:
/// `scalable/status/<name>.svg` under it.
pub const ICONS: &str = atomos_namespace::reverse_domain_path!("Weather", "icons");

/// Bytes aligned as GLib reads a resource in place: data that is not
/// aligned to eight bytes it copies first.
#[repr(C, align(8))]
struct Aligned<T: ?Sized>(T);

/// The compiled resource.
static BUNDLE: &Aligned<[u8]> = &Aligned(*include_bytes!("../data/resources/weather.gresource"));

/// Registers the resource with GIO, once per process, so that its files
/// are found by their paths.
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

/// The resource path of an icon of the resource, by its name.
#[must_use]
pub fn icon(name: &str) -> String {
    format!("{ICONS}/scalable/status/{name}.svg")
}

#[cfg(test)]
mod tests {
    use super::{icon, register};

    #[test]
    fn the_resource_holds_the_icons_by_their_names() {
        register().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        // Twice is once.
        register().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        for name in [
            "weather-clear-large",
            "weather-storm-small",
            "temperature-symbolic",
        ] {
            let path = icon(name);
            let bytes = gio::resources_lookup_data(&path, gio::ResourceLookupFlags::NONE)
                .expect("an icon of the resource");
            assert!(
                bytes.windows(4).any(|window| window == b"<svg"),
                "{path} is no picture"
            );
        }
    }
}

// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The Clocks' own icons and sounds, compiled into the program as one
//! GResource (decision 0109): the in-window symbolic icons of GNOME Clocks
//! (`data/gtk/icons/`), its 22 alarm sounds and the timer's sound
//! (`data/sounds/`), in `data/resources/clocks.gresource`, which GLib's
//! compiler makes in the oracle test that holds it, and `ATOMOS_BLESS=1`
//! writes there.

use std::sync::Once;

/// Where the resource's files are: the application's own path.
pub const BASE: &str = atomos_namespace::reverse_domain_path!("Clocks");

/// Where its icons are, as GTK's icon theme looks a resource path through:
/// `scalable/actions/<name>.svg` under it.
pub const ICONS: &str = atomos_namespace::reverse_domain_path!("Clocks", "icons");

/// Bytes aligned as GLib reads a resource in place: data that is not
/// aligned to eight bytes it copies first, all 1.8 MB of it.
#[repr(C, align(8))]
struct Aligned<T: ?Sized>(T);

/// The compiled resource.
static BUNDLE: &Aligned<[u8]> = &Aligned(*include_bytes!("../data/resources/clocks.gresource"));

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

/// The resource path of a sound's file (`toys.oga`).
#[must_use]
pub fn sound(file: &str) -> String {
    format!("{BASE}/sounds/{file}")
}

#[cfg(test)]
mod tests {
    use super::{register, sound};

    #[test]
    fn every_sound_of_the_engine_is_in_the_resource() {
        register().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        // Twice is once.
        register().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let files = atomos_clocks_model::sound::Sound::ALL
            .into_iter()
            .filter_map(atomos_clocks_model::sound::Sound::file)
            .chain([atomos_clocks_model::sound::TIMER_SOUND]);
        for file in files {
            let path = sound(file);
            let bytes = gio::resources_lookup_data(&path, gio::ResourceLookupFlags::NONE)
                .unwrap_or_else(|error| panic!("{path}: {}", atomos_error::said(&error)));
            assert!(bytes.starts_with(b"OggS"), "{path} is no Ogg stream");
        }
    }
}

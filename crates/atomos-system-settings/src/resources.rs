// SPDX-License-Identifier: GPL-3.0-or-later

//! The Settings' own icons, compiled into the program as one GResource
//! (decision 0109): GNOME Settings' panel icons (`panels/*/icons/`) --
//! each panel's own, and the Sound panel's speakers for its test -- in
//! `data/resources/settings.gresource`, which GLib's compiler makes in the
//! oracle test that holds it, and `ATOMOS_BLESS=1` writes there.

use std::sync::Once;

use atomos_journal::Priority;
use atomos_journal::message::desktop::APP_RESOURCES_NOT_REGISTERED;

/// Where the resource's icons are, as GTK's icon theme looks a resource
/// path through: `scalable/apps/<name>.svg` under it.
pub const ICONS: &str = atomos_namespace::reverse_domain_path!("SystemSettings", "icons");

/// Bytes aligned as GLib reads a resource in place: data that is not
/// aligned to eight bytes it copies first.
#[repr(C, align(8))]
struct Aligned<T: ?Sized>(T);

/// The compiled resource.
static BUNDLE: &Aligned<[u8]> = &Aligned(*include_bytes!("../data/resources/settings.gresource"));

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

/// Says to `journal` a resource that could not be registered: the panels
/// then show no icons.
pub fn registered(result: Result<(), glib::Error>, journal: &mut dyn atomos_journal::Journal) {
    if let Err(error) = result {
        journal.say(
            Priority::Warning,
            &APP_RESOURCES_NOT_REGISTERED,
            format_args!(
                "the icons could not be registered: {}",
                atomos_desktop_kit::journal::said(&error)
            ),
        );
    }
}

/// Puts the resource's icons into the icon theme of every display open.
pub fn icons() {
    for display in gtk::gdk::DisplayManager::get().list_displays() {
        gtk::IconTheme::for_display(&display).add_resource_path(ICONS);
    }
}

#[cfg(test)]
mod tests {
    use atomos_journal::message::desktop::APP_RESOURCES_NOT_REGISTERED;
    use atomos_journal::{Priority, Recording};
    use atomos_system_settings_model::panel::ALL;
    use atomos_system_settings_model::sound::PLAN;

    use super::{ICONS, register, registered};

    #[test]
    fn every_panel_s_own_icon_is_in_the_resource() {
        register().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        // Twice is once.
        register().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        for panel in ALL
            .into_iter()
            .filter(|panel| panel.icon().starts_with("org.gnome.Settings-"))
        {
            let path = format!("{ICONS}/scalable/apps/{}.svg", panel.icon());
            let bytes = gio::resources_lookup_data(&path, gio::ResourceLookupFlags::NONE)
                .unwrap_or_else(|error| panic!("{path}: {}", atomos_error::said(&error)));
            assert!(
                bytes.starts_with(b"<svg") || bytes.starts_with(b"<?xml"),
                "{path} is no SVG"
            );
        }
    }

    #[test]
    fn every_speaker_of_the_test_has_its_icon_in_the_resource() {
        register().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        for speaker in PLAN {
            let path = format!("{ICONS}/scalable/actions/{}.svg", speaker.icon);
            let bytes = gio::resources_lookup_data(&path, gio::ResourceLookupFlags::NONE)
                .unwrap_or_else(|error| panic!("{path}: {}", atomos_error::said(&error)));
            assert!(
                bytes.starts_with(b"<svg") || bytes.starts_with(b"<?xml"),
                "{path} is no SVG"
            );
        }
    }

    #[test]
    fn a_resource_not_registered_is_said() {
        let mut journal = Recording::default();
        registered(
            Err(glib::Error::new(
                gio::ResourceError::Internal,
                "the bundle is no resource",
            )),
            &mut journal,
        );
        registered(Ok(()), &mut journal);
        let said = journal.of(&APP_RESOURCES_NOT_REGISTERED);
        assert_eq!(journal.entries.len(), 1, "{journal:?}");
        assert_eq!(said[0].priority, Priority::Warning);
        assert_eq!(
            said[0].text,
            "the icons could not be registered: G_RESOURCE_ERROR_INTERNAL (its text withheld)"
        );
    }
}

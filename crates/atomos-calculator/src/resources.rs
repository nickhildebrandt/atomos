// SPDX-License-Identifier: GPL-3.0-or-later

//! The Calculator's own icons, compiled into the program as one GResource
//! (decision 0109): the views' symbolic icons, which the view picker and
//! the tabs show (roadmap M12.53), and the switch of a result's form's
//! ([`FORM_ICON`], Q-601), in `data/resources/calculator.gresource`,
//! which GLib's compiler makes in the oracle test that holds it, and
//! `ATOMOS_BLESS=1` writes there.

use std::sync::Once;

use atomos_journal::message::desktop::APP_RESOURCES_NOT_REGISTERED;
use atomos_journal::{Journal, Priority};

/// Where the resource's icons are, as GTK's icon theme looks a resource
/// path through: `scalable/actions/<name>.svg` under it.
pub const ICONS: &str = atomos_namespace::reverse_domain_path!("Calculator", "icons");

/// The icon of the display's switch between a result's decimal and its
/// fractions, which `data/ui/display.ui` names.
pub const FORM_ICON: &str = "calculator-fraction-symbolic";

/// Bytes aligned as GLib reads a resource in place: data that is not
/// aligned to eight bytes it copies first.
#[repr(C, align(8))]
struct Aligned<T: ?Sized>(T);

/// The compiled resource.
static BUNDLE: &Aligned<[u8]> = &Aligned(*include_bytes!("../data/resources/calculator.gresource"));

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

/// Says in `journal` where the resource could not be registered: the
/// views are shown without their icons.
pub fn loaded(registered: Result<(), glib::Error>, journal: &mut dyn Journal) {
    if let Err(error) = registered {
        journal.say(
            Priority::Warning,
            &APP_RESOURCES_NOT_REGISTERED,
            format_args!(
                "the views' icons could not be loaded: {}",
                atomos_desktop_kit::journal::said(&error)
            ),
        );
    }
}

/// Puts the resource's icons into the icon theme of a display; where the
/// resource is not registered, the theme finds none there.
pub fn icons(display: &gtk::gdk::Display) {
    gtk::IconTheme::for_display(display).add_resource_path(ICONS);
}

#[cfg(test)]
mod tests {
    use atomos_journal::message::desktop::APP_RESOURCES_NOT_REGISTERED;
    use atomos_journal::{Priority, Recording};

    use super::{FORM_ICON, ICONS, loaded, register};

    #[test]
    fn every_view_s_icon_and_the_form_s_are_in_the_resource() {
        register().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        // Twice is once.
        register().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let icons = crate::settings::View::ALL
            .into_iter()
            .map(crate::window::view_icon)
            .chain([FORM_ICON]);
        for icon in icons {
            let path = format!("{ICONS}/scalable/actions/{icon}.svg");
            let bytes = gio::resources_lookup_data(&path, gio::ResourceLookupFlags::NONE)
                .unwrap_or_else(|error| panic!("{path}: {}", atomos_error::said(&error)));
            assert!(
                bytes.windows(4).any(|part| part == b"<svg"),
                "{path} is no SVG"
            );
        }
        let mut journal = Recording::default();
        loaded(Ok(()), &mut journal);
        assert_eq!(journal.said(), Vec::<&str>::new(), "a resource registered");
    }

    /// A resource GIO refuses is said through the journal, once, as the
    /// catalogue's resources not registered, and nothing else happens.
    /// Technique: error injection; oracle: the call returns, and the
    /// journal's entries by their message.
    #[test]
    fn a_resource_not_registered_is_said_and_nothing_else_happens() {
        let mut journal = Recording::default();
        loaded(
            Err(glib::Error::new(
                gio::ResourceError::Internal,
                "not a resource",
            )),
            &mut journal,
        );
        assert_eq!(journal.said(), [APP_RESOURCES_NOT_REGISTERED.name]);
        assert_eq!(journal.entries[0].priority, Priority::Warning);
        assert_eq!(
            journal.entries[0].text,
            "the views' icons could not be loaded: G_RESOURCE_ERROR_INTERNAL (its text withheld)"
        );
    }
}

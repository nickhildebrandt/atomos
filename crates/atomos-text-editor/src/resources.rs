// SPDX-License-Identifier: GPL-3.0-or-later

//! The Text Editor's own data, compiled into the program as one GResource
//! (decision 0109): GtkSourceView language definitions of nftables,
//! systemd's units and OpenSSH's configuration, which GtkSourceView 5.16
//! lacks (roadmap M12.22), and upstream's printing style scheme, in
//! `data/resources/text-editor.gresource`, which GLib's
//! compiler makes in the oracle test that holds it, and `ATOMOS_BLESS=1`
//! writes there.
//!
//! GtkSourceView 5.4 and later read a search path given as a
//! `resource://` URI from the registered resources, as they read their own
//! built-in languages and schemes; no file is laid under `/usr/share`.

use std::sync::Once;

use atomos_journal::message::desktop::APP_RESOURCES_NOT_REGISTERED;
use atomos_journal::{Journal, Priority};

/// Where the resource's language definitions are.
pub const LANGUAGES: &str = atomos_namespace::reverse_domain_path!("TextEditor", "language-specs");

/// Where the resource's style schemes are: the printing scheme.
pub const SCHEMES: &str = atomos_namespace::reverse_domain_path!("TextEditor", "styles");

/// Bytes aligned as GLib reads a resource in place: data that is not
/// aligned to eight bytes it copies first.
#[repr(C, align(8))]
struct Aligned<T: ?Sized>(T);

/// The compiled resource.
static BUNDLE: &Aligned<[u8]> =
    &Aligned(*include_bytes!("../data/resources/text-editor.gresource"));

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

/// Says in `journal` where the resource could not be registered: nftables,
/// unit files and OpenSSH's configuration are shown without highlighting,
/// and printing uses GtkSourceView's default scheme.
pub fn loaded(registered: Result<(), glib::Error>, journal: &mut dyn Journal) {
    if let Err(error) = registered {
        journal.say(
            Priority::Warning,
            &APP_RESOURCES_NOT_REGISTERED,
            format_args!(
                "the languages and the printing scheme could not be loaded: {}",
                atomos_desktop_kit::journal::said(&error)
            ),
        );
    }
}

/// Puts the resource's languages and schemes first on GtkSourceView's
/// search paths, once at the start: GtkSourceView reads its languages'
/// path at the first language asked for and refuses a change after it.
pub fn prepend_search_paths() {
    sourceview5::LanguageManager::default().prepend_search_path(&format!("resource://{LANGUAGES}"));
    sourceview5::StyleSchemeManager::default()
        .prepend_search_path(&format!("resource://{SCHEMES}"));
}

#[cfg(test)]
mod tests {
    use atomos_journal::message::desktop::APP_RESOURCES_NOT_REGISTERED;
    use atomos_journal::{Priority, Recording};

    use super::{LANGUAGES, SCHEMES, loaded, register};

    /// Each file the manifest lists is found at its path once the resource
    /// is registered, twice registered as once, and is the file it names:
    /// a language definition of its id, the printing scheme. Technique:
    /// lookup of every listed path; oracle: the manifest
    /// `de.ts13.atomos.TextEditor.gresource.xml` and each file's root
    /// element.
    #[test]
    fn every_language_and_the_printing_scheme_are_in_the_resource() {
        register().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        // Twice is once.
        register().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let files = [
            (
                format!("{LANGUAGES}/nftables.lang"),
                "<language id=\"nftables\"",
            ),
            (
                format!("{LANGUAGES}/ssh-config.lang"),
                "<language id=\"ssh-config\"",
            ),
            (
                format!("{LANGUAGES}/systemd.lang"),
                "<language id=\"systemd\"",
            ),
            (
                format!("{SCHEMES}/printing.xml"),
                "<style-scheme id=\"printing\"",
            ),
        ];
        for (path, root) in files {
            let bytes = gio::resources_lookup_data(&path, gio::ResourceLookupFlags::NONE)
                .unwrap_or_else(|error| panic!("{path}: {}", atomos_error::said(&error)));
            assert!(
                bytes
                    .windows(root.len())
                    .any(|part| part == root.as_bytes()),
                "{path} holds no {root}"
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
            "the languages and the printing scheme could not be loaded: G_RESOURCE_ERROR_INTERNAL \
             (its text withheld)"
        );
    }
}

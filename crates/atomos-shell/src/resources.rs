// SPDX-License-Identifier: GPL-3.0-or-later

//! The shell's own icons, which the Adwaita icon theme has not, compiled
//! into the program as one GResource (the rulebook, R10.3; decision 0109):
//! the keep-awake toggle's and indicator's coffee cup (roadmap M12.41), in
//! `data/resources/shell.gresource`, which its oracle test compiles again
//! from `data/resources/de.ts13.atomos.Shell.gresource.xml` with GLib's
//! compiler and holds the committed file to -- and writes, under
//! `ATOMOS_BLESS=1` (`cargo xtask bless --ignored atomos-shell lib`).

use std::sync::Once;

/// Where its icons are, as GTK's icon theme looks a resource path through:
/// `scalable/status/<name>.svg` under it.
pub const ICONS: &str = "/de/ts13/atomos/Shell/icons";

/// The keep-awake toggle's and indicator's icon, a coffee cup.
pub const KEEP_AWAKE: &str = "keep-awake-symbolic";

/// Bytes aligned as GLib reads a resource in place: data that is not
/// aligned to eight bytes it copies first.
#[repr(C, align(8))]
struct Aligned<T: ?Sized>(T);

/// The compiled resource.
static BUNDLE: &Aligned<[u8]> = &Aligned(*include_bytes!("../data/resources/shell.gresource"));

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

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{ICONS, KEEP_AWAKE, register};

    #[test]
    fn every_icon_the_shell_names_is_in_the_resource() {
        // Requirement: R10.3, an icon of the shell's own is in its
        // GResource. Technique: every icon named. Oracle: the icon theme's
        // resource layout, `<path>/scalable/status/<name>.svg`.
        register().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        // Twice is once.
        register().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let path = format!("{ICONS}/scalable/status/{KEEP_AWAKE}.svg");
        let bytes = gio::resources_lookup_data(&path, gio::ResourceLookupFlags::NONE)
            .unwrap_or_else(|error| panic!("{path}: {}", atomos_error::said(&error)));
        assert!(
            bytes.windows(4).any(|part| part == b"<svg"),
            "{path} is no SVG"
        );
    }

    #[test]
    #[ignore = "an oracle: needs /usr/bin/glib-compile-resources and /usr/bin/xmllint, and the mechanism stage runs it"]
    fn the_compiled_resource_is_glib_s() {
        // Requirement: decision 0109, the committed bundle is what GLib's
        // compiler makes of its list. Technique: oracle comparison.
        // Oracle: glib-compile-resources, its SVGs stripped by xmllint.
        let data = Path::new(env!("CARGO_MANIFEST_DIR")).join("data/resources");
        let directory = tempfile::Builder::new()
            .prefix("shell-resource-")
            .tempdir()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let made = directory.path().join("shell.gresource");
        let status = atomos_testkit::run::command("/usr/bin/glib-compile-resources")
            .env_clear()
            .env("XMLLINT", "/usr/bin/xmllint")
            .arg("--sourcedir")
            .arg(&data)
            .arg("--target")
            .arg(&made)
            .arg(data.join("de.ts13.atomos.Shell.gresource.xml"))
            .status()
            .unwrap_or_else(|error| {
                panic!(
                    "glib-compile-resources could not be started: {}",
                    atomos_error::said(&error)
                )
            });
        assert!(status.success(), "glib-compile-resources: {status}");
        let read = |path: &Path| {
            std::fs::read(path).unwrap_or_else(|error| {
                panic!("{}: {}", path.display(), atomos_error::said(&error))
            })
        };
        let committed = data.join("shell.gresource");
        if atomos_testkit::golden::Mode::asked().blesses() {
            std::fs::write(&committed, read(&made)).unwrap_or_else(|error| {
                panic!("{}: {}", committed.display(), atomos_error::said(&error))
            });
        }
        assert!(
            read(&made) == read(&committed),
            "the committed shell.gresource is not its list's: ATOMOS_BLESS=1 writes it"
        );
    }
}

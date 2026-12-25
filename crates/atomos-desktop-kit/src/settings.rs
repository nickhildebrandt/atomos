// SPDX-License-Identifier: Apache-2.0

//! An app's GSettings, opened through a schema source that is asked first.
//! `g_settings_new` aborts the process where the schema is not installed --
//! a crash nobody could report -- so no app calls it: a missing schema is an
//! error the app says, and a test hands the source its fixture compiled.

use atomos_namespace::ReverseDomainName;

/// Why an app's settings could not be opened.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// GLib knows no schema directory at all.
    #[error("no settings schema is installed at all")]
    NoSource,
    /// The schema is not installed.
    #[error("the settings schema {schema} is not installed")]
    Missing {
        /// The schema's identifier.
        schema: String,
    },
    /// The schema has no path of its own, and GLib aborts where such a
    /// schema is opened without one: an app's settings are never
    /// relocatable.
    #[error("the settings schema {schema} is relocatable, and an app's has a path")]
    Relocatable {
        /// The schema's identifier.
        schema: String,
    },
}

/// The settings of the schema `identifier`, from the schemas installed in
/// the system: an app's own, made by `atomos_namespace::name!`, or one of a
/// standard's (GNOME's `org.gnome.desktop.interface`). A schema's id
/// written as text is none:
///
/// ```compile_fail,E0308
/// let _ = atomos_desktop_kit::settings::open("de.ts13.atomos.Calculator");
/// ```
///
/// # Errors
///
/// [`Error::NoSource`] where GLib knows no schema directory,
/// [`Error::Missing`] where the schema is not installed, and
/// [`Error::Relocatable`] where it has no path.
pub fn open(identifier: ReverseDomainName) -> Result<gio::Settings, Error> {
    let source = gio::SettingsSchemaSource::default().ok_or(Error::NoSource)?;
    open_from(&source, identifier)
}

/// The settings of the schema `identifier`, from `source` and the sources
/// it extends, in the backend GLib chooses (the memory backend where
/// `GSETTINGS_BACKEND=memory`, as a test sets it).
///
/// # Errors
///
/// [`Error::Missing`] where `source` has no such schema, and
/// [`Error::Relocatable`] where it has no path.
pub fn open_from(
    source: &gio::SettingsSchemaSource,
    identifier: ReverseDomainName,
) -> Result<gio::Settings, Error> {
    Ok(gio::Settings::new_full(
        &schema(source, identifier.word())?,
        None::<&gio::SettingsBackend>,
        None,
    ))
}

/// The settings of the schema `identifier`, from the schemas installed in
/// the system, at their defaults alone: on GSettings' memory backend,
/// which reads nothing of the person's settings and keeps what is written
/// to it for the process's life -- for a program not to read a database
/// it was handed that is not the person's.
///
/// # Errors
///
/// As [`open`].
pub fn open_at_defaults(identifier: ReverseDomainName) -> Result<gio::Settings, Error> {
    let source = gio::SettingsSchemaSource::default().ok_or(Error::NoSource)?;
    Ok(gio::Settings::new_full(
        &schema(&source, identifier.word())?,
        Some(&gio::memory_settings_backend_new()),
        None,
    ))
}

/// The schema `identifier` from `source` and the sources it extends, one
/// with a path.
fn schema(
    source: &gio::SettingsSchemaSource,
    identifier: &str,
) -> Result<gio::SettingsSchema, Error> {
    let schema = source
        .lookup(identifier, true)
        .ok_or_else(|| Error::Missing {
            schema: identifier.to_owned(),
        })?;
    if schema.path().is_none() {
        return Err(Error::Relocatable {
            schema: identifier.to_owned(),
        });
    }
    Ok(schema)
}

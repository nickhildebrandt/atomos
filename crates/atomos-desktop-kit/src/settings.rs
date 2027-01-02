// SPDX-License-Identifier: Apache-2.0

//! An app's GSettings, opened through a schema source that is asked first.
//! `g_settings_new` aborts the process where the schema is not installed --
//! a crash nobody could report -- so no app calls it: a missing schema is an
//! error the kit says as the app is launched (`program::application`), and
//! a test hands the source its fixture compiled.
//!
//! A key a window shows as a stateful action -- a menu's check or radio
//! item, a switch -- is the window's [`action`], never the settings' own
//! (`g_settings_create_action`), whose handler outlives the window.

use adw::prelude::*;
use atomos_namespace::ReverseDomainName;

atomos_error::error! {
    /// Why an app's settings could not be opened.
    #[derive(Debug, Clone, PartialEq, Eq)]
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
        /// The schema is not found by a start that has not the environment of
        /// the person's session, which names the desktop's schemas
        /// ([`SCHEMA_DIRECTORY`]): one from a login by ssh, as an
        /// administrator's.
        #[error(
            "{schema}: an app of the desktop is started from the person's session, whose \
             environment names its settings ({SCHEMA_DIRECTORY}); this start has not that \
             environment"
        )]
        OutsideTheSession {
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
/// [`Error::Missing`] where the schema is not installed --
/// [`Error::OutsideTheSession`] where the start's environment does not name
/// the desktop's schemas -- and [`Error::Relocatable`] where it has no
/// path.
pub fn open(identifier: ReverseDomainName) -> Result<gio::Settings, Error> {
    gio::SettingsSchemaSource::default()
        .ok_or(Error::NoSource)
        .and_then(|source| open_from(&source, identifier))
        .map_err(|error| {
            outside_the_session(
                error,
                identifier.word(),
                std::env::var_os(SCHEMA_DIRECTORY).is_some(),
            )
        })
}

/// The variable by which the person's session names the desktop's schemas
/// to GLib (the desktop module's environment of the person's service
/// manager).
pub const SCHEMA_DIRECTORY: &str = "GSETTINGS_SCHEMA_DIR";

/// `error`, the schema `identifier` [`Error::Missing`] -- or no schema
/// source at all, [`Error::NoSource`] -- made [`Error::OutsideTheSession`]
/// where the start's environment does not name the desktop's schemas
/// (`named` false): the schema is installed where the session names it,
/// and the start is not the session's.
fn outside_the_session(error: Error, identifier: &str, named: bool) -> Error {
    match error {
        Error::Missing { .. } | Error::NoSource if !named => Error::OutsideTheSession {
            schema: identifier.to_owned(),
        },
        error => error,
    }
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

/// The stateful action of `settings`' `key`, a boolean or any other type,
/// added to `window` under the key's name: its state is the key's value; a
/// boolean's activation turns it, any other's sets it to the parameter, and
/// a change of state asked of it writes the key -- a write the backend
/// refuses is said to the journal, and the state stays the key's -- and it
/// is enabled while the key can be written. It follows the key while
/// `window` lives, and lets go of the settings as `window` is disposed.
///
/// Not the settings' own action (`g_settings_create_action`): that one
/// follows the key by a handler that outlives its window, so that the key
/// changed after the window ended -- by another window, by the preferences
/// -- told an action group that was gone (a segmentation fault in
/// `g_action_group_action_state_changed`, seen in the Camera).
pub fn action(
    window: &impl IsA<gtk::ApplicationWindow>,
    settings: &gio::Settings,
    key: &'static str,
) -> gio::SimpleAction {
    let value = settings.value(key);
    let boolean = value.is::<bool>();
    let action = gio::SimpleAction::new_stateful(key, (!boolean).then_some(value.type_()), &value);
    action.connect_activate(glib::clone!(
        #[weak]
        settings,
        move |action, parameter| {
            let wanted = match parameter {
                Some(parameter) => parameter.clone(),
                None => (!settings.boolean(key)).to_variant(),
            };
            action.change_state(&wanted);
        }
    ));
    action.connect_change_state(glib::clone!(
        #[weak]
        settings,
        move |action, wanted| {
            if let Some(wanted) = wanted {
                if let Err(error) = settings.set_value(key, wanted) {
                    atomos_journal::desktop::setting_not_written(
                        &mut atomos_journal::Process,
                        format_args!(
                            "the setting {key} could not be written: {}",
                            crate::journal::said(&error)
                        ),
                    );
                }
                action.set_state(&settings.value(key));
            }
        }
    ));
    // The action follows the key while its window lives: the handler
    // watches the window, so GObject disconnects it as the window is
    // disposed, and a change after that reaches no action of a window gone.
    let follow = glib::closure_local!(
        #[strong]
        action,
        move |settings: gio::Settings, key: &str| action.set_state(&settings.value(key))
    );
    window.as_ref().watch_closure(&follow);
    settings.connect_closure(&format!("changed::{key}"), false, follow);
    // A key the administrator locked is no choice: the action is enabled
    // only while the key can be written, as the settings' own action is,
    // by GSettings' own binding, which ends with the action.
    settings.bind_writable(key, &action, "enabled", false);
    window.as_ref().add_action(&action);
    action
}

#[cfg(test)]
mod tests {
    use super::{Error, outside_the_session};

    const EXAMPLE: &str = "de.ts13.atomos.Example";

    #[test]
    fn a_missing_schema_is_a_start_outside_the_session_where_its_environment_names_none() {
        let missing = || Error::Missing {
            schema: EXAMPLE.to_owned(),
        };
        let outside = outside_the_session(missing(), EXAMPLE, false);
        assert_eq!(
            outside,
            Error::OutsideTheSession {
                schema: EXAMPLE.to_owned()
            }
        );
        let said = outside.to_string();
        assert!(!said.contains('\n'), "one line: {said}");
        assert!(said.contains("the person's session"), "{said}");
        assert!(said.contains("GSETTINGS_SCHEMA_DIR"), "{said}");
        assert_eq!(
            outside_the_session(Error::NoSource, EXAMPLE, false),
            outside
        );
        assert_eq!(outside_the_session(missing(), EXAMPLE, true), missing());
        assert_eq!(
            outside_the_session(Error::NoSource, EXAMPLE, true),
            Error::NoSource
        );
        let relocatable = Error::Relocatable {
            schema: EXAMPLE.to_owned(),
        };
        assert_eq!(
            outside_the_session(relocatable.clone(), EXAMPLE, false),
            relocatable
        );
    }
}

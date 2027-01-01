// SPDX-License-Identifier: Apache-2.0

//! The journal of an app of the atomos Desktop. What the app says itself is
//! an entry of a message of the journal's catalogue, said by atomos-journal's
//! one `say` (§5d rule 27, decision 0256): `atomos_journal::say(priority,
//! &MESSAGE, text)`, a failure with every cause under it as [`said`] says
//! it -- the app's own messages in `atomos_journal::message::<app>`, those
//! every app says alike in `atomos_journal::message::desktop`. What the
//! libraries the program links say through GLib's logging -- GLib's, GTK's,
//! libadwaita's -- reaches the same journal, through the one writer of
//! [`library`].
//!
//! **No entry names a person's file** (CONTRIBUTING §12d, "No entry holds a
//! person's content"; REQ-SEC-250). An error of GLib's -- GIO's, GTK's,
//! GStreamer's -- writes into its message the file it failed on ("Error
//! opening file /home/...": GIO's `g_file_*`), and an error a service
//! answered over D-Bus whatever text the service gave it. [`said`] is the
//! one way a program on the kit says an error in its journal --
//! `atomos_journal::foreign::said`, which links no GLib, handed each
//! error's domain and code as the kit reads them --: each such cause by
//! its code's name alone (`G_IO_ERROR_NOT_FOUND`), which says what failed
//! and not on what, and every other cause as `atomos_error::said` says it
//! -- atomos's own errors of a person's session say no such name in their
//! text (§12d), and keep a path for their callers as a field their text
//! does not format. The
//! operation that failed and the kind of place it failed on are the app's
//! own words around it. A window says the error whole, the file's name with
//! it: the person who opened the file reads it there, never in the journal.
//! What a library says through GLib's logging is said by its domain, level
//! and place, its text withheld ([`library`]). The lint stage's rule
//! C-JOURNAL-3 refuses, in the journal's writers of a program that links
//! GLib, what says GLib's text whole: `atomos_error::said`, an error's
//! `message()`, and `atomos_journal`'s `failed_if` and `failure`.

pub mod library;

use std::error::Error;
use std::fmt::Display;

use atomos_journal::Priority;
use atomos_journal::foreign::Coded;
use atomos_journal::message::Message;

/// `error` and every cause under it, as one line for the journal:
/// `atomos_journal::foreign::said`, which says each error of GLib's by its
/// code alone, its text withheld, as the kit reads it from a
/// `glib::Error`; every other cause as `atomos_error::said` says it.
#[must_use]
pub fn said(error: &(dyn Error + 'static)) -> String {
    atomos_journal::foreign::said(error, coded)
}

/// Says the error of `outcome`, an instance of the catalogue's `message`, at
/// `priority` in the process's journal, after `what` failed, as [`said`]
/// says it; a success says nothing. For a call whose failure the app only
/// reports -- a signal to the shell not sent on a connection gone -- and
/// that no test can make fail on a working machine: `atomos_journal`'s
/// `failed_if`, with GLib's text withheld.
#[track_caller]
pub fn failed_if<T, E: Error + 'static>(
    outcome: &Result<T, E>,
    priority: Priority,
    message: &'static Message,
    what: impl Display,
) {
    if let Err(error) = outcome {
        atomos_journal::say(priority, message, failure(what, error));
    }
}

/// What [`failed_if`] says of `error`, after `what` failed.
fn failure(what: impl Display, error: &(dyn Error + 'static)) -> String {
    format!("{what}: {}", said(error))
}

/// What [`said`] says `cause` by, where it is an error of GLib's: its
/// domain, its code, and, for an error a service answered over D-Bus, the
/// error's D-Bus name, which its service fixed
/// (`de.ts13.atomos.Console.Error.Failed`), never GDBus's code for all of
/// them.
fn coded(cause: &(dyn Error + 'static)) -> Option<Coded> {
    cause.downcast_ref::<glib::Error>().map(|error| Coded {
        remote: gio::DBusError::remote_error(error).map(String::from),
        ..Coded::new(error.domain().as_str().as_str(), error.code())
    })
}

#[cfg(test)]
mod tests {
    use atomos_journal::Priority;
    use atomos_journal::message::desktop::APP_SETTING_NOT_WRITTEN;

    use super::{failed_if, failure, said};

    /// Verifies: REQ-SEC-250. Technique: exhaustive over the enumerations
    /// GIO registers, every value. Oracle: GIO's own names of its codes,
    /// as its registered types hold them: `atomos_journal::foreign`'s
    /// table, transcribed from the header, names each code as GIO does.
    #[test]
    fn every_code_of_gio_s_is_named_as_gio_names_it() {
        use glib::prelude::StaticType as _;

        let registered = [
            ("g-io-error-quark", gio::IOErrorEnum::static_type()),
            ("g-resource-error-quark", gio::ResourceError::static_type()),
            ("g-dbus-error-quark", gio::DBusError::static_type()),
            ("g-resolver-error-quark", gio::ResolverError::static_type()),
            ("g-tls-error-quark", gio::TlsError::static_type()),
        ];
        for (domain, type_of) in registered {
            let values = glib::EnumClass::with_type(type_of)
                .unwrap_or_else(|| panic!("{domain}: no enumeration"));
            let mut codes = std::collections::BTreeSet::new();
            for value in values.values() {
                if codes.insert(value.value()) {
                    assert_eq!(
                        atomos_journal::foreign::named(domain, value.value()),
                        Some(value.name()),
                        "{domain}"
                    );
                }
            }
            let (_, _, names) = atomos_journal::foreign::DOMAINS
                .iter()
                .find(|(named, _, _)| *named == domain)
                .unwrap_or_else(|| panic!("{domain}: no table"));
            assert_eq!(names.len(), codes.len(), "{domain}");
        }
    }

    /// Verifies: REQ-SEC-250. Technique: partition -- an error of GIO's
    /// alone, under an error of atomos's own, an error a service answered
    /// over D-Bus, GLib's file error, a domain with no names the process
    /// knows, and a cause whose text
    /// its parent repeats. Oracle: GIO's message names the file it failed
    /// on (`g_file_read`: "Error opening file %s: %s"), GLib's names of the
    /// codes (`gioenums.h`, `gfileutils.h`), and the journal's content
    /// rule: the line says the code's name, and the rest of the chain as
    /// `atomos_error::said` says it.
    #[test]
    fn an_error_of_glib_s_is_said_by_its_code_s_name_and_never_its_text() {
        atomos_error::error! {
            #[error("the document could not be read")]
            #[derive(Debug)]
            struct Unread(#[source] glib::Error);
        }
        atomos_error::error! {
            #[error("the history could not be opened: no such file")]
            #[derive(Debug)]
            struct Repeating(#[source] std::io::Error);
        }

        let opened = glib::Error::new(
            gio::IOErrorEnum::NotFound,
            "Error opening file /home/ada/quillwort.txt: No such file or directory",
        );
        assert_eq!(said(&opened), "G_IO_ERROR_NOT_FOUND (its text withheld)");
        let bus = glib::Error::new(
            gio::IOErrorEnum::InvalidArgument,
            "Cannot determine bus address because the DBUS_STARTER_BUS_TYPE environment \
             variable is not set",
        );
        assert_eq!(
            said(&bus),
            "G_IO_ERROR_INVALID_ARGUMENT (its text withheld)"
        );
        let written = glib::Error::new(
            glib::FileError::Io,
            "Failed to write /home/ada/quillwort.txt",
        );
        assert_eq!(said(&written), "G_FILE_ERROR_IO (its text withheld)");
        let unregistered = glib::Error::new(gio::ResourceError::NotFound, "/de/ts13/x.ui");
        assert_eq!(
            said(&unregistered),
            "G_RESOURCE_ERROR_NOT_FOUND (its text withheld)"
        );
        let keyed = glib::Error::new(
            glib::KeyFileError::GroupNotFound,
            "Key file /home/ada/quillwort.ini does not have group",
        );
        assert_eq!(said(&keyed), "g-key-file-error-quark 4 (its text withheld)");
        assert_eq!(
            said(&Unread(opened)),
            "the document could not be read: G_IO_ERROR_NOT_FOUND (its text withheld)"
        );
        let refused = gio::DBusError::new_for_dbus_error(
            "de.ts13.atomos.Example.Error.Refused",
            "/home/ada/quillwort.txt is not yours",
        );
        assert_eq!(
            said(&refused),
            "de.ts13.atomos.Example.Error.Refused (its text withheld)"
        );
        let unread = std::io::Error::new(std::io::ErrorKind::NotFound, "no such file");
        assert_eq!(
            said(&Repeating(unread)),
            "the history could not be opened: no such file"
        );
    }

    /// Verifies: REQ-SEC-250. A failure is said after what failed, GLib's
    /// text withheld, through the process's journal, on the test's
    /// standard error, which the runner keeps; a success says nothing
    /// (oracle: `atomos_journal::failed_if`'s form, `what: chain`).
    #[test]
    fn a_failure_the_app_only_reports_is_said_and_a_success_not_at_all() {
        let closed = glib::Error::new(gio::IOErrorEnum::Closed, "/home/ada/quillwort.txt");
        assert_eq!(
            failure("the change could not be said", &closed),
            "the change could not be said: G_IO_ERROR_CLOSED (its text withheld)"
        );
        failed_if(
            &Ok::<(), glib::Error>(()),
            Priority::Warning,
            &APP_SETTING_NOT_WRITTEN,
            "nothing failed",
        );
        failed_if(
            &Err::<(), _>(glib::Error::new(
                gio::IOErrorEnum::Closed,
                "/home/ada/quillwort.txt",
            )),
            Priority::Warning,
            &APP_SETTING_NOT_WRITTEN,
            "the change could not be said",
        );
    }
}

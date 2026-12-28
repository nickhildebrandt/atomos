// SPDX-License-Identifier: Apache-2.0

//! A line for the journal, as every atomos program inside an image says one
//! (§5d rule 27): through atomos-journal's journal of the process, which
//! speaks journald's native protocol where the app's standard error is
//! journald's, as the session starts it (decision 0256). A failure is said
//! whole, with every cause under it (§5d rule 39).
//!
//! **No line names a person's file** (CONTRIBUTING §12d, "No entry holds a
//! person's content"; REQ-SEC-250). An error of GLib's -- GIO's, GTK's,
//! GStreamer's -- writes into its message the file it failed on ("Error
//! opening file /home/...": GIO's `g_file_*`), so [`failure`] says each
//! such cause by its code's name alone (`G_IO_ERROR_NOT_FOUND`), which
//! names what failed and not on what; atomos's own errors say no such name
//! in their text, and keep a path for their callers as a field their text
//! does not format.

use atomos_journal::Priority;

/// Says `text` to the journal at `priority`, through the process's journal
/// (decision 0256), from the line that calls it: each of its lines a line
/// of the journal's where it is written as text.
#[track_caller]
pub fn say(priority: Priority, text: &str) {
    atomos_journal::say(priority, text);
}

/// Says `error` to the journal at `priority`, after `what` failed: its
/// message and every cause under it.
#[track_caller]
pub fn failed(priority: Priority, what: &str, error: &(dyn std::error::Error + 'static)) {
    say(priority, &failure(what, error));
}

/// Says the error of `result` to the journal at `priority`, after `what`
/// failed ([`failed`]); a success says nothing. For a call whose failure the
/// app only reports -- a signal to the shell not sent on a connection gone
/// -- and that no test can make fail on a working machine.
#[track_caller]
pub fn failed_if<T, E: std::error::Error + 'static>(
    result: Result<T, E>,
    priority: Priority,
    what: &str,
) {
    if let Err(error) = result {
        failed(priority, what, &error);
    }
}

/// What [`failed`] says: `what`, and the error with every cause under it,
/// as `atomos_error::said` says a chain -- its one walk,
/// `atomos_error::said_by` -- but an error of GLib's by its code's name
/// ([`foreign`]), never its message; for a caller to hold what it says to
/// the journal in a test.
#[must_use]
pub fn failure(what: &str, error: &(dyn std::error::Error + 'static)) -> String {
    let chain = atomos_error::said_by(error, |cause| {
        cause
            .downcast_ref::<glib::Error>()
            .map_or_else(|| cause.to_string(), foreign)
    });
    format!("{what}: {chain}")
}

/// The error domains whose codes GLib registers as an enumeration of their
/// own, by the domain's name and the enumeration's type: GIO's, and
/// GStreamer's, registered once GStreamer is.
const ENUMERATED: [(&str, &str); 8] = [
    ("g-io-error-quark", "GIOErrorEnum"),
    ("g-dbus-error-quark", "GDBusError"),
    ("g-resolver-error-quark", "GResolverError"),
    ("g-tls-error-quark", "GTlsError"),
    ("gst-core-error-quark", "GstCoreError"),
    ("gst-library-error-quark", "GstLibraryError"),
    ("gst-resource-error-quark", "GstResourceError"),
    ("gst-stream-error-quark", "GstStreamError"),
];

/// The domain of GLib's file errors, whose codes GLib registers no type
/// for, and their names in the order of their codes (`GFileError`).
const FILE_ERRORS: (&str, [&str; 25]) = (
    "g-file-error-quark",
    [
        "EXIST",
        "ISDIR",
        "ACCES",
        "NAMETOOLONG",
        "NOENT",
        "NOTDIR",
        "NXIO",
        "NODEV",
        "ROFS",
        "TXTBSY",
        "FAULT",
        "LOOP",
        "NOSPC",
        "NOMEM",
        "MFILE",
        "NFILE",
        "BADF",
        "INVAL",
        "PIPE",
        "AGAIN",
        "INTR",
        "IO",
        "PERM",
        "NOSYS",
        "FAILED",
    ],
);

/// An error of GLib's as a line says it: its code's name, which names what
/// failed -- `G_IO_ERROR_NOT_FOUND` -- and that its message, which names
/// the file it failed on, is withheld. An error a service answered over
/// D-Bus is named by the error's D-Bus name, which its service fixed:
/// `de.ts13.atomos.Console.Error.Failed`, never GDBus's code for all of
/// them. A domain whose codes have no name the process knows is said by
/// its own name and the code.
#[must_use]
pub fn foreign(error: &glib::Error) -> String {
    if let Some(name) = gio::DBusError::remote_error(error) {
        return format!("{name} (its text withheld)");
    }
    format!("{} (its text withheld)", code_named(error))
}

/// The name of `error`'s code: its enumeration's, GLib's file error's, or
/// its domain's name and the code.
fn code_named(error: &glib::Error) -> String {
    use glib::prelude::StaticType as _;

    let domain = error.domain();
    let domain = domain.as_str();
    let code = error.code();
    if domain == FILE_ERRORS.0
        && let Some(name) = usize::try_from(code)
            .ok()
            .and_then(|at| FILE_ERRORS.1.get(at))
    {
        return format!("G_FILE_ERROR_{name}");
    }
    // GIO's enumerations are registered when first asked for.
    let _ = (
        gio::IOErrorEnum::static_type(),
        gio::DBusError::static_type(),
        gio::ResolverError::static_type(),
        gio::TlsError::static_type(),
    );
    ENUMERATED
        .iter()
        .find(|(named, _)| *named == domain)
        .and_then(|(_, type_name)| glib::Type::from_name(*type_name))
        .and_then(glib::EnumClass::with_type)
        .and_then(|values| values.value(code).map(|value| value.name().to_owned()))
        .unwrap_or_else(|| format!("{domain} {code}"))
}

#[cfg(test)]
mod tests {
    use atomos_journal::Priority;

    use super::{failed, failed_if, failure, foreign, say};

    #[test]
    fn a_failure_is_said_with_its_cause() {
        #[derive(Debug, thiserror::Error)]
        #[error("the history could not be opened")]
        struct Unopened(#[source] std::io::Error);
        let error = Unopened(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "no such file",
        ));
        assert_eq!(
            failure("the app could not start", &error),
            "the app could not start: the history could not be opened: no such file"
        );
        // The two say through the functions held above, on the test's
        // standard error, which the runner keeps.
        say(Priority::Info, "started");
        failed(Priority::Warning, "the app could not start", &error);
        failed_if(
            Ok::<bool, Unopened>(true),
            Priority::Warning,
            "nothing failed",
        );
        failed_if(
            Err::<bool, Unopened>(error),
            Priority::Warning,
            "the change could not be said",
        );
    }

    /// Verifies: REQ-SEC-250. Technique: partition -- an error of GIO's
    /// alone, under an error of atomos's own, an error a service answered
    /// over D-Bus, GLib's file error, a domain with no names the process
    /// knows, and a cause whose text its parent repeats. Oracle: GIO's
    /// message names the file it failed on (`g_file_read`: "Error opening
    /// file %s: %s"), GLib's names of the codes (`gioenums.h`,
    /// `gfileutils.h`), and the journal's content rule: the line says the
    /// code's name, and the rest of the chain as `atomos_error::said` says
    /// it.
    #[test]
    fn an_error_of_glib_s_is_said_by_its_code_s_name_and_never_its_text() {
        #[derive(Debug, thiserror::Error)]
        #[error("the document could not be read")]
        struct Unread(#[source] glib::Error);
        #[derive(Debug, thiserror::Error)]
        #[error("the history could not be opened: no such file")]
        struct Repeating(#[source] std::io::Error);

        let opened = glib::Error::new(
            gio::IOErrorEnum::NotFound,
            "Error opening file /home/ada/quillwort.txt: No such file or directory",
        );
        assert_eq!(foreign(&opened), "G_IO_ERROR_NOT_FOUND (its text withheld)");
        assert_eq!(
            failure("a document could not be opened", &opened),
            "a document could not be opened: G_IO_ERROR_NOT_FOUND (its text withheld)"
        );
        let bus = glib::Error::new(
            gio::IOErrorEnum::InvalidArgument,
            "Cannot determine bus address because the DBUS_STARTER_BUS_TYPE environment \
             variable is not set",
        );
        assert_eq!(
            foreign(&bus),
            "G_IO_ERROR_INVALID_ARGUMENT (its text withheld)"
        );
        let written = glib::Error::new(
            glib::FileError::Io,
            "Failed to write /home/ada/quillwort.txt",
        );
        assert_eq!(foreign(&written), "G_FILE_ERROR_IO (its text withheld)");
        let keyed = glib::Error::new(
            glib::KeyFileError::GroupNotFound,
            "Key file /home/ada/quillwort.ini does not have group",
        );
        assert_eq!(
            foreign(&keyed),
            "g-key-file-error-quark 4 (its text withheld)"
        );
        assert_eq!(
            failure(
                "the window could not show a document",
                &Unread(opened.clone())
            ),
            "the window could not show a document: the document could not be read: \
             G_IO_ERROR_NOT_FOUND (its text withheld)"
        );
        let refused = gio::DBusError::new_for_dbus_error(
            "de.ts13.atomos.Example.Error.Refused",
            "/home/ada/quillwort.txt is not yours",
        );
        assert_eq!(
            failure("a document could not be handed over", &refused),
            "a document could not be handed over: de.ts13.atomos.Example.Error.Refused (its \
             text withheld)"
        );
        assert_eq!(
            failure(
                "the app could not start",
                &Repeating(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "no such file"
                ))
            ),
            "the app could not start: the history could not be opened: no such file"
        );
    }
}

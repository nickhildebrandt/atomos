// SPDX-License-Identifier: Apache-2.0

//! A foreign library's error, said in an entry by its code alone
//! (CONTRIBUTING §12d, "No entry holds a person's content"; REQ-SEC-250).
//!
//! An error of GLib's -- GIO's, GLib's own, GStreamer's -- writes into its
//! message the file it failed on ("Error opening file /home/...": GIO's
//! `g_file_*`), and an error a service answered over D-Bus whatever text
//! the service gave it. [`said`] says a chain of errors as
//! `atomos_error::said` does, by its one walk, `atomos_error::said_by`, but
//! each such error by what its library numbers it, its text withheld: a
//! [`Coded`], the name of its domain and its code, and the name a peer on
//! D-Bus answered it by. The program that links the library reads those
//! from its error -- the desktop kit's `journal::said`, atomos-gstreamer's
//! `said` --, and this crate, which links none, names the code by the
//! library's enumeration ([`named`]): the names transcribed from GLib's
//! and GStreamer's headers, and held to the names the libraries register
//! for them by the tests of the two, which link them.

use std::error::Error;
use std::fmt::{self, Display};

/// An error of a foreign library's as the program that links the library
/// reads it: the name of its domain, its code in the domain, and, for an
/// error a peer on D-Bus answered, the error's name on the bus.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Coded {
    /// The name of the error's domain, its quark's: `g-io-error-quark`.
    pub domain: &'static str,
    /// The error's code in its domain.
    pub code: i32,
    /// The name of the error on D-Bus, where a peer answered it: the name
    /// its service fixed (`de.ts13.atomos.Console.Error.Failed`), which
    /// says more than GDBus's one code for all of them.
    pub remote: Option<String>,
}

impl Coded {
    /// An error of `domain` numbered `code`, which no peer answered.
    #[must_use]
    pub const fn new(domain: &'static str, code: i32) -> Self {
        Self {
            domain,
            code,
            remote: None,
        }
    }
}

/// The error by its name on D-Bus, else by its code's name ([`named`]),
/// else by its domain's name and its code -- each with its text withheld.
impl Display for Coded {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (&self.remote, named(self.domain, self.code)) {
            (Some(remote), _) => write!(formatter, "{remote} (its text withheld)"),
            (None, Some(name)) => write!(formatter, "{name} (its text withheld)"),
            (None, None) => write!(
                formatter,
                "{} {} (its text withheld)",
                self.domain, self.code
            ),
        }
    }
}

/// `error` and every cause under it, as one line for the journal: as
/// `atomos_error::said` says a chain, but each cause `coded` reads as a
/// foreign library's error -- or that a `std::io::Error` carries
/// (`std::io::Error::get_ref`) -- said as its [`Coded`], its text
/// withheld; every other cause by its message, as `atomos_error::said`
/// says it -- atomos's own errors say no person's file in their text
/// (§12d), and keep a path for their callers as a field their text does
/// not format.
#[must_use]
pub fn said(
    error: &(dyn Error + 'static),
    coded: impl Fn(&(dyn Error + 'static)) -> Option<Coded>,
) -> String {
    atomos_error::said_by(error, |cause| {
        coded_within(cause, &coded).map_or_else(|| cause.to_string(), |coded| coded.to_string())
    })
}

/// What `coded` reads of `cause`, or of the error `cause` carries as its
/// own text, at any depth.
fn coded_within(
    cause: &(dyn Error + 'static),
    coded: &impl Fn(&(dyn Error + 'static)) -> Option<Coded>,
) -> Option<Coded> {
    coded(cause).or_else(|| carried(cause).and_then(|inner| coded_within(inner, coded)))
}

/// The error a `std::io::Error` carries, which it says as its own text and
/// whose `source()` it passes over to the carried error's own: as GIO's
/// streams hand an error of GLib's on to `std::io`'s readers and writers
/// (`gio`'s `into_read`, `into_write`), the file's name in its text.
fn carried<'e>(cause: &'e (dyn Error + 'static)) -> Option<&'e (dyn Error + 'static)> {
    let inner = cause.downcast_ref::<std::io::Error>()?.get_ref()?;
    Some(inner)
}

/// The name of `code` in the error domain named `domain`, as its library's
/// enumeration names it (`G_IO_ERROR_NOT_FOUND`); none for a domain
/// [`DOMAINS`] does not hold, or a code its enumeration does not.
#[must_use]
pub fn named(domain: &str, code: i32) -> Option<&'static str> {
    let (_, first, names) = DOMAINS.iter().find(|(named, _, _)| *named == domain)?;
    let at = usize::try_from(code.checked_sub(*first)?).ok()?;
    names.get(at).copied()
}

/// The error domains whose codes [`named`] names: each by its quark's
/// name, its first code, and the names of its codes in their order, as the
/// library's header declares them -- `gioenums.h` (GLib 2.84) for GIO's,
/// `gfileutils.h` for GLib's file errors, `gsterror.h` (GStreamer 1.26)
/// for GStreamer's, whose `*_NUM_ERRORS` counts the codes and names none.
/// GIO's code 44 has two names, `G_IO_ERROR_BROKEN_PIPE` and its alias
/// `G_IO_ERROR_CONNECTION_CLOSED`; it goes by the first, as GIO registers
/// it.
pub const DOMAINS: [(&str, i32, &[&str]); 10] = [
    ("g-io-error-quark", 0, &IO),
    ("g-resource-error-quark", 0, &RESOURCE),
    ("g-dbus-error-quark", 0, &DBUS),
    ("g-resolver-error-quark", 0, &RESOLVER),
    ("g-tls-error-quark", 0, &TLS),
    ("g-file-error-quark", 0, &FILE),
    ("gst-core-error-quark", 1, &GST_CORE),
    ("gst-library-error-quark", 1, &GST_LIBRARY),
    ("gst-resource-error-quark", 1, &GST_RESOURCE),
    ("gst-stream-error-quark", 1, &GST_STREAM),
];

/// GIO's errors, `GIOErrorEnum`.
const IO: [&str; 49] = [
    "G_IO_ERROR_FAILED",
    "G_IO_ERROR_NOT_FOUND",
    "G_IO_ERROR_EXISTS",
    "G_IO_ERROR_IS_DIRECTORY",
    "G_IO_ERROR_NOT_DIRECTORY",
    "G_IO_ERROR_NOT_EMPTY",
    "G_IO_ERROR_NOT_REGULAR_FILE",
    "G_IO_ERROR_NOT_SYMBOLIC_LINK",
    "G_IO_ERROR_NOT_MOUNTABLE_FILE",
    "G_IO_ERROR_FILENAME_TOO_LONG",
    "G_IO_ERROR_INVALID_FILENAME",
    "G_IO_ERROR_TOO_MANY_LINKS",
    "G_IO_ERROR_NO_SPACE",
    "G_IO_ERROR_INVALID_ARGUMENT",
    "G_IO_ERROR_PERMISSION_DENIED",
    "G_IO_ERROR_NOT_SUPPORTED",
    "G_IO_ERROR_NOT_MOUNTED",
    "G_IO_ERROR_ALREADY_MOUNTED",
    "G_IO_ERROR_CLOSED",
    "G_IO_ERROR_CANCELLED",
    "G_IO_ERROR_PENDING",
    "G_IO_ERROR_READ_ONLY",
    "G_IO_ERROR_CANT_CREATE_BACKUP",
    "G_IO_ERROR_WRONG_ETAG",
    "G_IO_ERROR_TIMED_OUT",
    "G_IO_ERROR_WOULD_RECURSE",
    "G_IO_ERROR_BUSY",
    "G_IO_ERROR_WOULD_BLOCK",
    "G_IO_ERROR_HOST_NOT_FOUND",
    "G_IO_ERROR_WOULD_MERGE",
    "G_IO_ERROR_FAILED_HANDLED",
    "G_IO_ERROR_TOO_MANY_OPEN_FILES",
    "G_IO_ERROR_NOT_INITIALIZED",
    "G_IO_ERROR_ADDRESS_IN_USE",
    "G_IO_ERROR_PARTIAL_INPUT",
    "G_IO_ERROR_INVALID_DATA",
    "G_IO_ERROR_DBUS_ERROR",
    "G_IO_ERROR_HOST_UNREACHABLE",
    "G_IO_ERROR_NETWORK_UNREACHABLE",
    "G_IO_ERROR_CONNECTION_REFUSED",
    "G_IO_ERROR_PROXY_FAILED",
    "G_IO_ERROR_PROXY_AUTH_FAILED",
    "G_IO_ERROR_PROXY_NEED_AUTH",
    "G_IO_ERROR_PROXY_NOT_ALLOWED",
    "G_IO_ERROR_BROKEN_PIPE",
    "G_IO_ERROR_NOT_CONNECTED",
    "G_IO_ERROR_MESSAGE_TOO_LARGE",
    "G_IO_ERROR_NO_SUCH_DEVICE",
    "G_IO_ERROR_DESTINATION_UNSET",
];

/// GIO's resources' errors, `GResourceError`.
const RESOURCE: [&str; 2] = ["G_RESOURCE_ERROR_NOT_FOUND", "G_RESOURCE_ERROR_INTERNAL"];

/// GDBus's errors, `GDBusError`: the bus's own, each GDBus's name for an
/// error of `org.freedesktop.DBus.Error`.
const DBUS: [&str; 45] = [
    "G_DBUS_ERROR_FAILED",
    "G_DBUS_ERROR_NO_MEMORY",
    "G_DBUS_ERROR_SERVICE_UNKNOWN",
    "G_DBUS_ERROR_NAME_HAS_NO_OWNER",
    "G_DBUS_ERROR_NO_REPLY",
    "G_DBUS_ERROR_IO_ERROR",
    "G_DBUS_ERROR_BAD_ADDRESS",
    "G_DBUS_ERROR_NOT_SUPPORTED",
    "G_DBUS_ERROR_LIMITS_EXCEEDED",
    "G_DBUS_ERROR_ACCESS_DENIED",
    "G_DBUS_ERROR_AUTH_FAILED",
    "G_DBUS_ERROR_NO_SERVER",
    "G_DBUS_ERROR_TIMEOUT",
    "G_DBUS_ERROR_NO_NETWORK",
    "G_DBUS_ERROR_ADDRESS_IN_USE",
    "G_DBUS_ERROR_DISCONNECTED",
    "G_DBUS_ERROR_INVALID_ARGS",
    "G_DBUS_ERROR_FILE_NOT_FOUND",
    "G_DBUS_ERROR_FILE_EXISTS",
    "G_DBUS_ERROR_UNKNOWN_METHOD",
    "G_DBUS_ERROR_TIMED_OUT",
    "G_DBUS_ERROR_MATCH_RULE_NOT_FOUND",
    "G_DBUS_ERROR_MATCH_RULE_INVALID",
    "G_DBUS_ERROR_SPAWN_EXEC_FAILED",
    "G_DBUS_ERROR_SPAWN_FORK_FAILED",
    "G_DBUS_ERROR_SPAWN_CHILD_EXITED",
    "G_DBUS_ERROR_SPAWN_CHILD_SIGNALED",
    "G_DBUS_ERROR_SPAWN_FAILED",
    "G_DBUS_ERROR_SPAWN_SETUP_FAILED",
    "G_DBUS_ERROR_SPAWN_CONFIG_INVALID",
    "G_DBUS_ERROR_SPAWN_SERVICE_INVALID",
    "G_DBUS_ERROR_SPAWN_SERVICE_NOT_FOUND",
    "G_DBUS_ERROR_SPAWN_PERMISSIONS_INVALID",
    "G_DBUS_ERROR_SPAWN_FILE_INVALID",
    "G_DBUS_ERROR_SPAWN_NO_MEMORY",
    "G_DBUS_ERROR_UNIX_PROCESS_ID_UNKNOWN",
    "G_DBUS_ERROR_INVALID_SIGNATURE",
    "G_DBUS_ERROR_INVALID_FILE_CONTENT",
    "G_DBUS_ERROR_SELINUX_SECURITY_CONTEXT_UNKNOWN",
    "G_DBUS_ERROR_ADT_AUDIT_DATA_UNKNOWN",
    "G_DBUS_ERROR_OBJECT_PATH_IN_USE",
    "G_DBUS_ERROR_UNKNOWN_OBJECT",
    "G_DBUS_ERROR_UNKNOWN_INTERFACE",
    "G_DBUS_ERROR_UNKNOWN_PROPERTY",
    "G_DBUS_ERROR_PROPERTY_READ_ONLY",
];

/// GIO's resolver's errors, `GResolverError`.
const RESOLVER: [&str; 3] = [
    "G_RESOLVER_ERROR_NOT_FOUND",
    "G_RESOLVER_ERROR_TEMPORARY_FAILURE",
    "G_RESOLVER_ERROR_INTERNAL",
];

/// GIO's TLS errors, `GTlsError`.
const TLS: [&str; 9] = [
    "G_TLS_ERROR_UNAVAILABLE",
    "G_TLS_ERROR_MISC",
    "G_TLS_ERROR_BAD_CERTIFICATE",
    "G_TLS_ERROR_NOT_TLS",
    "G_TLS_ERROR_HANDSHAKE",
    "G_TLS_ERROR_CERTIFICATE_REQUIRED",
    "G_TLS_ERROR_EOF",
    "G_TLS_ERROR_INAPPROPRIATE_FALLBACK",
    "G_TLS_ERROR_BAD_CERTIFICATE_PASSWORD",
];

/// GLib's file errors, `GFileError`, for which GLib registers no type.
const FILE: [&str; 25] = [
    "G_FILE_ERROR_EXIST",
    "G_FILE_ERROR_ISDIR",
    "G_FILE_ERROR_ACCES",
    "G_FILE_ERROR_NAMETOOLONG",
    "G_FILE_ERROR_NOENT",
    "G_FILE_ERROR_NOTDIR",
    "G_FILE_ERROR_NXIO",
    "G_FILE_ERROR_NODEV",
    "G_FILE_ERROR_ROFS",
    "G_FILE_ERROR_TXTBSY",
    "G_FILE_ERROR_FAULT",
    "G_FILE_ERROR_LOOP",
    "G_FILE_ERROR_NOSPC",
    "G_FILE_ERROR_NOMEM",
    "G_FILE_ERROR_MFILE",
    "G_FILE_ERROR_NFILE",
    "G_FILE_ERROR_BADF",
    "G_FILE_ERROR_INVAL",
    "G_FILE_ERROR_PIPE",
    "G_FILE_ERROR_AGAIN",
    "G_FILE_ERROR_INTR",
    "G_FILE_ERROR_IO",
    "G_FILE_ERROR_PERM",
    "G_FILE_ERROR_NOSYS",
    "G_FILE_ERROR_FAILED",
];

/// GStreamer's core errors, `GstCoreError`, from code 1.
const GST_CORE: [&str; 14] = [
    "GST_CORE_ERROR_FAILED",
    "GST_CORE_ERROR_TOO_LAZY",
    "GST_CORE_ERROR_NOT_IMPLEMENTED",
    "GST_CORE_ERROR_STATE_CHANGE",
    "GST_CORE_ERROR_PAD",
    "GST_CORE_ERROR_THREAD",
    "GST_CORE_ERROR_NEGOTIATION",
    "GST_CORE_ERROR_EVENT",
    "GST_CORE_ERROR_SEEK",
    "GST_CORE_ERROR_CAPS",
    "GST_CORE_ERROR_TAG",
    "GST_CORE_ERROR_MISSING_PLUGIN",
    "GST_CORE_ERROR_CLOCK",
    "GST_CORE_ERROR_DISABLED",
];

/// GStreamer's libraries' errors, `GstLibraryError`, from code 1.
const GST_LIBRARY: [&str; 6] = [
    "GST_LIBRARY_ERROR_FAILED",
    "GST_LIBRARY_ERROR_TOO_LAZY",
    "GST_LIBRARY_ERROR_INIT",
    "GST_LIBRARY_ERROR_SHUTDOWN",
    "GST_LIBRARY_ERROR_SETTINGS",
    "GST_LIBRARY_ERROR_ENCODE",
];

/// GStreamer's resources' errors, `GstResourceError`, from code 1.
const GST_RESOURCE: [&str; 15] = [
    "GST_RESOURCE_ERROR_FAILED",
    "GST_RESOURCE_ERROR_TOO_LAZY",
    "GST_RESOURCE_ERROR_NOT_FOUND",
    "GST_RESOURCE_ERROR_BUSY",
    "GST_RESOURCE_ERROR_OPEN_READ",
    "GST_RESOURCE_ERROR_OPEN_WRITE",
    "GST_RESOURCE_ERROR_OPEN_READ_WRITE",
    "GST_RESOURCE_ERROR_CLOSE",
    "GST_RESOURCE_ERROR_READ",
    "GST_RESOURCE_ERROR_WRITE",
    "GST_RESOURCE_ERROR_SEEK",
    "GST_RESOURCE_ERROR_SYNC",
    "GST_RESOURCE_ERROR_SETTINGS",
    "GST_RESOURCE_ERROR_NO_SPACE_LEFT",
    "GST_RESOURCE_ERROR_NOT_AUTHORIZED",
];

/// GStreamer's streams' errors, `GstStreamError`, from code 1.
const GST_STREAM: [&str; 13] = [
    "GST_STREAM_ERROR_FAILED",
    "GST_STREAM_ERROR_TOO_LAZY",
    "GST_STREAM_ERROR_NOT_IMPLEMENTED",
    "GST_STREAM_ERROR_TYPE_NOT_FOUND",
    "GST_STREAM_ERROR_WRONG_TYPE",
    "GST_STREAM_ERROR_CODEC_NOT_FOUND",
    "GST_STREAM_ERROR_DECODE",
    "GST_STREAM_ERROR_ENCODE",
    "GST_STREAM_ERROR_DEMUX",
    "GST_STREAM_ERROR_MUX",
    "GST_STREAM_ERROR_FORMAT",
    "GST_STREAM_ERROR_DECRYPT",
    "GST_STREAM_ERROR_DECRYPT_NOKEY",
];

#[cfg(test)]
mod tests {
    use std::error::Error;

    use super::{Coded, DOMAINS, named, said};

    atomos_error::error! {
        /// An error of a library's as a test makes it: its domain, its code,
        /// a peer's name for it, and a text that names a person's file.
        #[derive(Debug)]
        struct Foreign(Coded);
    }

    impl std::fmt::Display for Foreign {
        fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter
                .write_str("Error opening file /home/ada/quillwort.txt: No such file or directory")
        }
    }

    atomos_error::error! {
        /// An error of the program's own, over a cause.
        #[error("the document could not be read")]
        #[derive(Debug)]
        struct Unread(#[source] Foreign);
    }

    atomos_error::error! {
        /// An error of the program's own whose text repeats its cause's, as a
        /// layer of another crate's writes it.
        #[error("the history could not be opened: no such file")]
        #[derive(Debug)]
        struct Repeating(#[source] std::io::Error);
    }

    /// What a test's program reads of its errors: a [`Foreign`]'s coding.
    fn coded(cause: &(dyn Error + 'static)) -> Option<Coded> {
        cause
            .downcast_ref::<Foreign>()
            .map(|Foreign(coded)| coded.clone())
    }

    /// Verifies: REQ-SEC-250. Technique: partition -- a coded error alone,
    /// under an error of the program's own, one a peer answered on D-Bus,
    /// one whose domain no table holds, one whose code its domain's does
    /// not, a chain of no coded error whose cause its parent repeats, and a
    /// coded error an error of `std::io`'s carries, once and twice.
    /// Oracle: GLib's names of the codes (`gioenums.h`, `gsterror.h`) and
    /// the journal's content rule: a coded error is said by its name and
    /// never its text, the rest of the chain as `atomos_error::said` says
    /// it.
    #[test]
    fn a_foreign_error_is_said_by_its_code_s_name_and_never_its_text() {
        let found = Foreign(Coded::new("g-io-error-quark", 1));
        assert_eq!(
            said(&found, coded),
            "G_IO_ERROR_NOT_FOUND (its text withheld)"
        );
        assert_eq!(
            said(&Unread(found), coded),
            "the document could not be read: G_IO_ERROR_NOT_FOUND (its text withheld)"
        );
        let answered = Foreign(Coded {
            remote: Some("de.ts13.atomos.Example.Error.Refused".to_owned()),
            ..Coded::new("g-io-error-quark", 36)
        });
        assert_eq!(
            said(&answered, coded),
            "de.ts13.atomos.Example.Error.Refused (its text withheld)"
        );
        let keyed = Foreign(Coded::new("g-key-file-error-quark", 4));
        assert_eq!(
            said(&keyed, coded),
            "g-key-file-error-quark 4 (its text withheld)"
        );
        let counted = Foreign(Coded::new("gst-resource-error-quark", 16));
        assert_eq!(
            said(&counted, coded),
            "gst-resource-error-quark 16 (its text withheld)"
        );
        let unread = std::io::Error::new(std::io::ErrorKind::NotFound, "no such file");
        assert_eq!(
            said(&Repeating(unread), coded),
            "the history could not be opened: no such file"
        );
        // An error of `std::io`'s that carries a coded one says its text as
        // its own, and passes it over as its source.
        let streamed = std::io::Error::other(Foreign(Coded::new("g-io-error-quark", 14)));
        assert_eq!(
            said(&streamed, coded),
            "G_IO_ERROR_PERMISSION_DENIED (its text withheld)"
        );
        let twice = std::io::Error::other(std::io::Error::other(Foreign(Coded::new(
            "g-io-error-quark",
            12,
        ))));
        assert_eq!(
            said(&twice, coded),
            "G_IO_ERROR_NO_SPACE (its text withheld)"
        );
    }

    /// Verifies: REQ-SEC-250. Technique: boundary value -- each domain's
    /// first and last code, and the codes beside them. Oracle: the headers'
    /// enumerations: GIO's from 0, GStreamer's from 1, `*_NUM_ERRORS` and a
    /// negative code naming none.
    #[test]
    fn a_code_is_named_from_its_domain_s_first_to_its_last() {
        assert_eq!(named("g-io-error-quark", 0), Some("G_IO_ERROR_FAILED"));
        assert_eq!(
            named("g-io-error-quark", 48),
            Some("G_IO_ERROR_DESTINATION_UNSET")
        );
        assert_eq!(named("g-io-error-quark", 49), None);
        assert_eq!(named("g-io-error-quark", -1), None);
        assert_eq!(named("g-io-error-quark", i32::MIN), None);
        assert_eq!(named("gst-core-error-quark", 0), None);
        assert_eq!(
            named("gst-core-error-quark", 1),
            Some("GST_CORE_ERROR_FAILED")
        );
        assert_eq!(
            named("gst-stream-error-quark", 13),
            Some("GST_STREAM_ERROR_DECRYPT_NOKEY")
        );
        assert_eq!(named("gst-stream-error-quark", 14), None);
        assert_eq!(named("g-file-error-quark", 12), Some("G_FILE_ERROR_NOSPC"));
        assert_eq!(named("an-unknown-quark", 0), None);
    }

    /// Verifies: REQ-SEC-250. Technique: property over every table. Oracle:
    /// each library prefixes its enumeration's names with the domain's own
    /// (`g-io-error-quark` -> `G_IO_ERROR_`), and names each code once.
    #[test]
    fn every_name_of_a_domain_is_its_own_and_said_once() {
        for (domain, _, names) in DOMAINS {
            let prefix = format!(
                "{}_",
                domain
                    .trim_end_matches("-quark")
                    .replace('-', "_")
                    .to_uppercase()
            );
            let mut seen = std::collections::BTreeSet::new();
            for name in names {
                assert!(name.starts_with(&prefix), "{domain}: {name}");
                assert!(seen.insert(name), "{domain}: {name} twice");
            }
        }
    }
}

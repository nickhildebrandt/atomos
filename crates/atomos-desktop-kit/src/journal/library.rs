// SPDX-License-Identifier: Apache-2.0

//! What the libraries a program links say through GLib's logging -- GLib's
//! own, GIO's, GTK's and libadwaita's warnings and criticals, and the
//! failed checks (`g_return_if_fail`) every library says through GLib --
//! said in the program's journal as every entry of atomos's is (decision
//! 0256): one writer for the process, [`install`]ed first in `main` (the
//! desktop's rulebook, R13.4). GStreamer's own debug log does not go
//! through GLib's, and is not said here.
//!
//! GLib's own writer sends to journald by itself where the program's
//! standard error is journald's stream, but as GLib does: no line of the
//! library is held to a share, and the program's name is whatever GLib was
//! told of it, nothing on a process that has not told it yet. Through the
//! program's journal each message is an entry of 0256's:
//!
//! - **its priority** the one GLib's own journald writer gives its level
//!   (`gmessages.c`, `log_level_to_priority`): an error `err`, a critical
//!   and a warning `warning` -- a critical is a check a library made of its
//!   caller, which the program survives --, a message `notice`, an info
//!   `info`, a debug message `debug`;
//! - **its place** the library's own -- `CODE_FILE`, `CODE_LINE` and
//!   `CODE_FUNC` as the library's build gave them; for a message of GLib's
//!   older interface, which names none, the function a failed check names
//!   at the head of its text (`gtk_widget_get_parent: assertion ...
//!   failed`), where the head is a library function's name and nothing
//!   else; any other message that names no place shares its domain's one
//!   line --,
//!   so that each line of the library's is held to its share
//!   ([`atomos_journal::limit`]), and the program's line that hands it on
//!   is no line of its;
//! - **its domain** the library's, or the part of it, that said it, as the
//!   field GLib's own writer names it by, `GLIB_DOMAIN`, and in the entry's
//!   text: "a message of Gtk's (its text withheld)";
//! - **its text withheld**, at every level, and every other field the
//!   library named with it: a library's message writes what it was handed,
//!   and GTK's, GIO's and GStreamer's name a person's file, a window's
//!   title or a document's ("Error opening file /home/...", GIO's
//!   `g_file_*`), which no entry holds (CONTRIBUTING §12d, REQ-SEC-250). The
//!   domain, the level and the library's place find the line that said it;
//!   a developer reads its text in a test, whose harness keeps it
//!   (`atomos-desktop-testkit`'s writer), or in the library's source;
//! - **what GLib drops** dropped alike: a debug or info message of a domain
//!   `G_MESSAGES_DEBUG` does not name ([`glib::log_writer_default_would_drop`]),
//!   so that nothing debugs by default (decision 0256 §4);
//! - **what GLib ends the process for** ended for alike, once it is said:
//!   an error, which GLib ends the process for itself once the writer
//!   returns; and a level `G_DEBUG` makes fatal (`fatal-warnings`,
//!   `fatal-criticals`, read through `g_log_set_always_fatal` as GLib set
//!   it while it loaded), which for a structured message only the writer
//!   ends the process for -- GLib's own writer does, and so does this one.
//!   A message of GLib's older interface (`g_log`) GLib ends the process
//!   for itself. Such a message is never dropped: one at debug, which the
//!   journal says only where the process's detail is raised (decision
//!   0352), is said at info.

use std::sync::{Mutex, PoisonError};

use atomos_journal::detail::Detail;
use atomos_journal::entry::{Entry, FieldName, LibraryPlace};
use atomos_journal::field::{Field, Technical};
use atomos_journal::{Journal, Priority};
use glib::{LogField, LogLevel, LogLevels, LogWriterOutput};

/// The field GLib names a message's domain by: the library, or the part of
/// it, that logged it -- `Gtk`, `GLib-GIO`, `Adwaita`.
pub const DOMAIN: &str = "GLIB_DOMAIN";

/// The field GLib marks a message of its older interface with, `g_log`'s,
/// whose fatality GLib judges itself.
const OLDER_INTERFACE: &str = "GLIB_OLD_LOG_API";

/// Makes `journal` the writer of every message the process logs through
/// GLib, from now on. Called first in a program's `main` with the process's
/// journal, [`atomos_journal::Process`], before GTK starts: GLib takes one
/// writer a process, and a second call is the program's mistake, which
/// panics (a test's harness installs its own, `atomos-desktop-testkit`'s).
pub fn install(journal: impl Journal + Send + 'static) {
    // The levels `G_DEBUG` made fatal, which GLib read as it loaded: asked
    // by setting them, and set back as they were.
    let fatal = glib::log_set_always_fatal(LogLevels::empty());
    let _ = glib::log_set_always_fatal(fatal);
    let journal = Mutex::new(journal);
    glib::log_set_writer_func(move |level, fields| {
        let ends = ends_the_process(fatal, level, fields);
        let written = write(
            &mut *journal.lock().unwrap_or_else(PoisonError::into_inner),
            level,
            fields,
            ends,
        );
        if ends {
            std::process::abort();
        }
        written
    });
}

/// Whether a message GLib logged at `level` with `fields` ends the process
/// once it is said, where GLib makes `fatal` fatal: a structured message at
/// one of them, but an error, which GLib ends the process for itself, as it
/// does for every message of its older interface.
#[must_use]
pub fn ends_the_process(fatal: LogLevels, level: LogLevel, fields: &[LogField<'_>]) -> bool {
    let flag = match level {
        LogLevel::Error => return false,
        LogLevel::Critical => LogLevels::LEVEL_CRITICAL,
        LogLevel::Warning => LogLevels::LEVEL_WARNING,
        LogLevel::Message => LogLevels::LEVEL_MESSAGE,
        LogLevel::Info => LogLevels::LEVEL_INFO,
        LogLevel::Debug => LogLevels::LEVEL_DEBUG,
    };
    fatal.contains(flag) && !fields.iter().any(|field| field.key() == OLDER_INTERFACE)
}

/// Says the message GLib logged at `level` with `fields` in `journal`, as
/// the module says; or nothing where GLib's own writer would drop it, unless
/// it is `fatal`: a message that ends the process is never dropped. Handled
/// either way: no other writer is asked.
pub fn write(
    journal: &mut dyn Journal,
    level: LogLevel,
    fields: &[LogField<'_>],
    fatal: bool,
) -> LogWriterOutput {
    let text = |key: &str| {
        fields
            .iter()
            .find(|field| field.key() == key)
            .and_then(LogField::value_str)
    };
    if !fatal && glib::log_writer_default_would_drop(level, text(DOMAIN)) {
        return LogWriterOutput::Handled;
    }
    let file = text("CODE_FILE");
    let named = text("CODE_FUNC");
    let checked = || {
        fields
            .iter()
            .find(|field| field.key() == "MESSAGE")
            .and_then(LogField::value_bytes)
            .and_then(checked_in)
    };
    let place = LibraryPlace {
        file,
        line: text("CODE_LINE").and_then(|line| line.parse().ok()),
        function: named.or_else(|| file.is_none().then(checked).flatten()),
    };
    let domain = text(DOMAIN);
    let own: Vec<Field> = domain
        .and_then(|domain| Some(Field::new(FieldName::checked(DOMAIN)?, &Technical(domain))))
        .into_iter()
        .collect();
    // A message that ends the process is never dropped: one at debug, which
    // the journal says only where the process's detail is raised (decision
    // 0352), is said at info.
    let said_at = match priority(level) {
        debug if fatal && !Detail::Normal.admits(debug) => Priority::Info,
        other => other,
    };
    journal.record(&Entry::library(said_at, &withheld(domain), place).with(&own));
    LogWriterOutput::Handled
}

/// The function a failed check of GLib's names at the head of `message`, its
/// text before the first `:` (`gtk_widget_get_parent: assertion ...
/// failed`, `g_return_if_fail_warning`'s form), where that head is a C
/// identifier of a library's function, its words joined by `_`: a
/// function's name, never a person's content, which a head of another form
/// may be ("Error opening file /home/...", a name alone).
fn checked_in(message: &[u8]) -> Option<&str> {
    let end = message.iter().position(|byte| *byte == b':')?;
    let head = &message[..end];
    let identifier = head
        .first()
        .is_some_and(|first| first.is_ascii_alphabetic() || *first == b'_')
        && head
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
        && head.contains(&b'_');
    identifier.then(|| std::str::from_utf8(head).ok()).flatten()
}

/// The text of an entry of a message of `domain`'s: whose it is, never what
/// it said.
fn withheld(domain: Option<&str>) -> String {
    domain.map_or_else(
        || "a library's message (its text withheld)".to_owned(),
        |domain| format!("a message of {domain}'s (its text withheld)"),
    )
}

/// The journal's priority of GLib's `level`, as GLib's own journald writer
/// gives it.
#[must_use]
pub const fn priority(level: LogLevel) -> Priority {
    match level {
        LogLevel::Error => Priority::Error,
        LogLevel::Critical | LogLevel::Warning => Priority::Warning,
        LogLevel::Message => Priority::Notice,
        LogLevel::Info => Priority::Info,
        // Read back as syslog counts it, the last of its levels: a debug
        // priority is the journal's to make, and said only where the
        // process's detail is raised (decision 0352).
        LogLevel::Debug => {
            let [.., debug] = Priority::ALL;
            debug
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixDatagram;

    use atomos_journal::{Priority, System};
    use glib::{GStr, LogField, LogLevel, LogLevels, LogWriterOutput};

    use super::{checked_in, ends_the_process, priority, write};

    /// Verifies: REQ-SEC-250. Technique: equivalence partitioning -- a
    /// failed check's head, one that is a path, one with a space, one that
    /// starts with a digit, a word alone (a name), an empty head, none at
    /// all, and bytes that are no text. Oracle: GLib's `g_return_if_fail_warning` form, and C's
    /// identifiers: only a function's name is a place.
    #[test]
    fn only_a_function_s_name_at_a_message_s_head_is_its_place() {
        assert_eq!(
            checked_in(b"gtk_widget_get_parent: assertion failed"),
            Some("gtk_widget_get_parent")
        );
        assert_eq!(checked_in(b"_private2: x"), Some("_private2"));
        for unplaced in [
            &b"/home/ada/quillwort.txt: no such file"[..],
            b"Error opening file /home/ada/x: gone",
            b"2nd: x",
            b"ada: x",
            b": x",
            b"no colon at all",
            b"caf\xc3\xa9: x",
        ] {
            assert_eq!(checked_in(unplaced), None, "{unplaced:?}");
        }
    }

    /// A socket that takes datagrams, as journald's does, and a journal
    /// that sends to it.
    fn journald(directory: &atomos_testkit::shallow::Directory) -> (UnixDatagram, System) {
        let path = directory.path().join("socket");
        let socket = UnixDatagram::bind(&path)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        socket
            .set_nonblocking(true)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let journal = System::to(&path, "atomos-test")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        (socket, journal)
    }

    /// Every datagram `socket` holds, as text.
    fn received(socket: &UnixDatagram) -> Vec<String> {
        let mut datagrams = Vec::new();
        let mut buffer = vec![0; 65_536];
        while let Ok(length) = socket.recv(&mut buffer) {
            datagrams.push(String::from_utf8_lossy(&buffer[..length]).into_owned());
        }
        datagrams
    }

    /// The kit's directory (§5d rule 31), whose path is short wherever it
    /// lies: journald's socket is bound in it.
    fn temporary() -> atomos_testkit::shallow::Directory {
        atomos_testkit::shallow::directory("desktop-kit-journal")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    /// `name`, which ends in a zero, as GLib's field key.
    fn key(name: &'static [u8]) -> &'static GStr {
        GStr::from_utf8_with_nul(name)
            .unwrap_or_else(|error| panic!("a log field's key: {}", atomos_error::said(&error)))
    }

    fn field<'a>(key: &'a GStr, value: &'a [u8]) -> LogField<'a> {
        LogField::new(key, value)
    }

    /// Verifies: REQ-SEC-250. A warning of GTK's as GTK logs it,
    /// structured, said at GTK's place with its domain and the program's
    /// name, once, its text withheld: GLib's own priority field is not said
    /// beside the entry's (oracle: decision 0256's fields,
    /// `systemd.journal-fields(7)`, and the journal's content rule: the
    /// file the message names is in no entry).
    #[test]
    fn a_warning_of_gtk_s_is_an_entry_at_gtk_s_place_by_its_domain_its_text_withheld() {
        let directory = temporary();
        let (socket, mut journal) = journald(&directory);
        let fields = [
            field(key(b"GLIB_DOMAIN\0"), b"Gtk"),
            field(key(b"PRIORITY\0"), b"4"),
            field(key(b"CODE_FILE\0"), b"../gtk/gtkwidget.c"),
            field(key(b"CODE_LINE\0"), b"4021"),
            field(key(b"CODE_FUNC\0"), b"gtk_widget_measure"),
            field(
                key(b"MESSAGE\0"),
                b"Error opening file /home/ada/quillwort.txt: No such file or directory",
            ),
        ];
        assert_eq!(
            write(&mut journal, LogLevel::Warning, &fields, false),
            LogWriterOutput::Handled
        );
        assert_eq!(
            received(&socket),
            ["SYSLOG_IDENTIFIER=atomos-test\nPRIORITY=4\n\
                 CODE_FILE=../gtk/gtkwidget.c\nCODE_LINE=4021\nCODE_FUNC=gtk_widget_measure\n\
                 GLIB_DOMAIN=Gtk\nMESSAGE=a message of Gtk's (its text withheld)\n"]
        );
    }

    /// Verifies: REQ-SEC-250. A message of GLib's older interface names no
    /// place and no domain field of its own but the one GLib adds: said
    /// without a place, by its domain alone (partition: no `CODE_*` at all;
    /// a field the journal refuses by name, one whose value is no text, and
    /// one a library named of its own, none of them said).
    #[test]
    fn a_message_without_a_place_is_said_by_its_domain_alone() {
        let directory = temporary();
        let (socket, mut journal) = journald(&directory);
        let fields = [
            field(key(b"GLIB_DOMAIN\0"), b"GLib-GIO"),
            field(key(b"GLIB_OLD_LOG_API\0"), b"1"),
            field(key(b"lower-case\0"), b"refused"),
            field(key(b"BINARY\0"), b"\xff\xfe"),
            field(key(b"MESSAGE\0"), b"not \xffall text"),
        ];
        let _ = write(&mut journal, LogLevel::Critical, &fields, false);
        assert_eq!(
            received(&socket),
            [
                "SYSLOG_IDENTIFIER=atomos-test\nPRIORITY=4\nGLIB_DOMAIN=GLib-GIO\n\
              MESSAGE=a message of GLib-GIO's (its text withheld)\n"
            ]
        );
        // A failed check names its function at the head of its text: its
        // place, which the text withheld says no more.
        let checked = [
            field(key(b"GLIB_DOMAIN\0"), b"Gtk"),
            field(key(b"GLIB_OLD_LOG_API\0"), b"1"),
            field(
                key(b"MESSAGE\0"),
                b"gtk_widget_get_parent: assertion 'GTK_IS_WIDGET (widget)' failed",
            ),
        ];
        let _ = write(&mut journal, LogLevel::Critical, &checked, false);
        assert_eq!(
            received(&socket),
            [
                "SYSLOG_IDENTIFIER=atomos-test\nPRIORITY=4\nCODE_FUNC=gtk_widget_get_parent\n\
              GLIB_DOMAIN=Gtk\nMESSAGE=a message of Gtk's (its text withheld)\n"
            ]
        );
        // A message of no domain is a library's.
        let _ = write(&mut journal, LogLevel::Message, &[], false);
        assert_eq!(
            received(&socket),
            [
                "SYSLOG_IDENTIFIER=atomos-test\nPRIORITY=5\nMESSAGE=a library's message (its text \
              withheld)\n"
            ]
        );
    }

    /// A debug message GLib's own writer drops -- of a domain
    /// `G_MESSAGES_DEBUG` does not name, which a test's run does not set --
    /// is dropped alike: nothing debugs by default (decision 0256 §4); one
    /// that ends the process is said, its text withheld at the debug level
    /// too (REQ-SEC-250).
    #[test]
    fn a_debug_message_glib_would_drop_is_not_said() {
        let directory = temporary();
        let (socket, mut journal) = journald(&directory);
        assert!(glib::log_writer_default_would_drop(
            LogLevel::Debug,
            Some("Gtk")
        ));
        let fields = [
            field(key(b"GLIB_DOMAIN\0"), b"Gtk"),
            field(key(b"MESSAGE\0"), b"a frame clock tick"),
        ];
        assert_eq!(
            write(&mut journal, LogLevel::Debug, &fields, false),
            LogWriterOutput::Handled
        );
        assert_eq!(received(&socket), Vec::<String>::new());
        // The same message where it ends the process is said all the same,
        // at info: at debug the normal detail would drop it.
        let _ = write(&mut journal, LogLevel::Debug, &fields, true);
        assert_eq!(
            received(&socket),
            [
                "SYSLOG_IDENTIFIER=atomos-test\nPRIORITY=6\nGLIB_DOMAIN=Gtk\n\
              MESSAGE=a message of Gtk's (its text withheld)\n"
            ]
        );
    }

    /// Which messages end the process once said (decision table: each
    /// level, in the fatal levels or not; a structured message or one of
    /// GLib's older interface; oracle: `gmessages.c`, `g_log_writer_default`
    /// and `g_log_structured_array`).
    #[test]
    fn a_structured_message_at_a_fatal_level_ends_the_process_but_an_error() {
        let structured = [field(key(b"MESSAGE\0"), b"m")];
        let older = [
            field(key(b"GLIB_OLD_LOG_API\0"), b"1"),
            field(key(b"MESSAGE\0"), b"m"),
        ];
        let every = LogLevels::all();
        for level in [
            LogLevel::Critical,
            LogLevel::Warning,
            LogLevel::Message,
            LogLevel::Info,
            LogLevel::Debug,
        ] {
            assert!(ends_the_process(every, level, &structured), "{level:?}");
            assert!(!ends_the_process(every, level, &older), "{level:?}");
            assert!(
                !ends_the_process(LogLevels::empty(), level, &structured),
                "{level:?}"
            );
        }
        // GLib ends the process for an error itself, after its writer.
        assert!(!ends_the_process(every, LogLevel::Error, &structured));
        // `fatal-warnings` makes warnings and criticals fatal, and no other.
        let warnings = LogLevels::LEVEL_WARNING | LogLevels::LEVEL_CRITICAL;
        assert!(ends_the_process(warnings, LogLevel::Critical, &structured));
        assert!(!ends_the_process(warnings, LogLevel::Message, &structured));
    }

    /// Every level of GLib's at the priority GLib's own journald writer
    /// gives it (decision table; oracle: `gmessages.c`'s
    /// `log_level_to_priority`).
    #[test]
    fn each_level_of_glib_s_is_the_priority_glib_gives_it() {
        for (level, wanted) in [
            (LogLevel::Error, Priority::Error),
            (LogLevel::Critical, Priority::Warning),
            (LogLevel::Warning, Priority::Warning),
            (LogLevel::Message, Priority::Notice),
            (LogLevel::Info, Priority::Info),
            (
                LogLevel::Debug,
                Priority::of_level(7).expect("syslog's debug"),
            ),
        ] {
            assert_eq!(priority(level), wanted, "{level:?}");
        }
    }
}

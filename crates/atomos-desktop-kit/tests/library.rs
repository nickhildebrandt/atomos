// SPDX-License-Identifier: Apache-2.0

//! The writer of what the libraries a program links say through GLib
//! (`journal::library`), installed in a process of its own as a program's
//! `main` installs it, and handed messages by GLib itself: a warning of
//! GTK's as GTK logs it, structured; one of GLib's older interface, which
//! GLib makes structured before its writer sees it; and one line of GTK's
//! said past its share. Each reaches a journal's socket as decision 0256's
//! entry, by its domain, its text withheld (oracle: the datagrams journald
//! takes, read back; the share, 0256 §3; REQ-SEC-250: the file a message
//! names is in no entry). And a warning `G_DEBUG` makes fatal ends the process once it
//! is said, as GLib's own writer ends it.

use std::os::unix::net::UnixDatagram;
use std::os::unix::process::ExitStatusExt as _;

use atomos_desktop_kit::journal::library;
use atomos_journal::limit::BURST;
use atomos_journal::{Process, System};
use glib::{GStr, LogField, LogLevel};

/// Every datagram `socket` holds, as text.
fn received(socket: &UnixDatagram) -> Vec<String> {
    let mut datagrams = Vec::new();
    let mut buffer = vec![0; 65_536];
    while let Ok(length) = socket.recv(&mut buffer) {
        datagrams.push(String::from_utf8_lossy(&buffer[..length]).into_owned());
    }
    datagrams
}

/// `name`, which ends in a zero, as GLib's field key.
fn key(name: &'static [u8]) -> &'static GStr {
    GStr::from_utf8_with_nul(name)
        .unwrap_or_else(|error| panic!("a log field's key: {}", atomos_error::said(&error)))
}

/// A warning GTK logs from `gtk_widget_measure`.
fn gtk_s_warning() {
    glib::log_structured_array(
        LogLevel::Warning,
        &[
            LogField::new(key(b"PRIORITY\0"), b"4"),
            LogField::new(key(b"CODE_FILE\0"), b"../gtk/gtkwidget.c"),
            LogField::new(key(b"CODE_LINE\0"), b"4021"),
            LogField::new(key(b"CODE_FUNC\0"), b"gtk_widget_measure"),
            LogField::new(
                key(b"MESSAGE\0"),
                b"Error opening file /home/ada/quillwort.txt: No such file or directory",
            ),
            LogField::new(key(b"GLIB_DOMAIN\0"), b"Gtk"),
        ],
    );
}

#[test]
fn what_a_library_says_through_glib_is_an_entry_of_the_program_s_journal() {
    let directory = atomos_testkit::shallow::directory("desktop-kit-library")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let path = directory.path().join("socket");
    let socket =
        UnixDatagram::bind(&path).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    socket
        .set_nonblocking(true)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    library::install(
        System::to(&path, "atomos-test")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
    );

    gtk_s_warning();
    assert_eq!(
        received(&socket),
        ["SYSLOG_IDENTIFIER=atomos-test\nPRIORITY=4\n\
             CODE_FILE=../gtk/gtkwidget.c\nCODE_LINE=4021\nCODE_FUNC=gtk_widget_measure\n\
             GLIB_DOMAIN=Gtk\nMESSAGE=a message of Gtk's (its text withheld)\n"]
    );

    // GLib's older interface, `g_log`, as its default handler hands a
    // message on: GLib names its domain and that it came that way, and no
    // place; said by the domain alone, at the function its failed check
    // names.
    glib::log_default_handler(
        Some("GLib-GIO"),
        LogLevel::Critical,
        Some("check_unclosed: assertion failed"),
    );
    assert_eq!(
        received(&socket),
        [
            "SYSLOG_IDENTIFIER=atomos-test\nPRIORITY=4\nCODE_FUNC=check_unclosed\n\
             GLIB_DOMAIN=GLib-GIO\nMESSAGE=a message of GLib-GIO's (its text withheld)\n"
        ]
    );

    // The same line of GTK's, past its share: one more than the share is
    // left out, and the line's other entries were each said once. The
    // first of them was said above.
    let mut said = 1;
    for _ in 0..BURST {
        gtk_s_warning();
        said += received(&socket).len();
    }
    assert_eq!(said, usize::try_from(BURST).unwrap_or(0));
}

/// The variable that makes this test's own run the child of
/// [`a_warning_g_debug_makes_fatal_ends_the_process_once_it_is_said`].
const CHILD: &str = "ATOMOS_DESKTOP_KIT_TEST_CHILD";

/// Under `G_DEBUG=fatal-warnings`, a structured warning -- which GLib
/// leaves to its writer to end the process for -- is said, and then the
/// process ends by `SIGABRT`, as under GLib's own writer (oracle: GLib's
/// `g_log_set_always_fatal`: "it is up to the writer function to determine
/// which log messages are fatal"; the child's standard error, where its
/// journal writes text with no journald's stream named).
#[test]
fn a_warning_g_debug_makes_fatal_ends_the_process_once_it_is_said() {
    if std::env::var_os(CHILD).is_some() {
        library::install(Process);
        gtk_s_warning();
        return;
    }
    let program = std::env::current_exe()
        .unwrap_or_else(|error| panic!("this test's program: {}", atomos_error::said(&error)));
    let ran = atomos_testkit::run::Run::new(program)
        .args([
            "--exact",
            "a_warning_g_debug_makes_fatal_ends_the_process_once_it_is_said",
            "--test-threads=1",
        ])
        .env(CHILD, "1")
        .env("G_DEBUG", "fatal-warnings")
        .env("JOURNAL_STREAM", "")
        .output()
        .unwrap_or_else(|error| panic!("the child: {}", atomos_error::said(&error)));
    let errors = String::from_utf8_lossy(&ran.stderr);
    assert_eq!(ran.status.signal(), Some(6), "{ran:?}");
    assert!(
        errors.starts_with("<4>a message of Gtk's (its text withheld)\n"),
        "{errors}"
    );
}

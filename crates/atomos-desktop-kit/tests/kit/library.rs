// SPDX-License-Identifier: Apache-2.0

//! GTK's own warning through the writer of what the libraries a program
//! links say (`journal::library`, decision 0256): a child of this test's
//! program, on the harness's display, installs the writer as a program's
//! `main` does, starts GTK and hands a label two markups it cannot parse
//! from one line of the program's -- and GTK warns from its own source,
//! `gtk_label_set_markup`'s, as it would in any app. What reaches the
//! child's journal is read back: an entry at `warning`, of GTK's domain,
//! at GTK's own file, line and function, which name the one line of GTK's
//! both warnings came from -- the line the limit holds to its share (0256
//! §3) -- and the program's name, not GLib's; GTK's text, which writes the
//! markup it was handed, in no entry (REQ-SEC-250).

use std::collections::BTreeMap;
use std::os::unix::net::UnixDatagram;
use std::path::Path;

use atomos_desktop_kit::journal::library;
use atomos_journal::System;
use atomos_testkit::run::Run;

/// The variable that makes a run of this test's program the child of
/// [`gtk_s_own_warning_is_an_entry_at_gtk_s_place`], naming the journal's
/// socket it writes to.
pub(crate) const JOURNAL_OF_THE_CHILD: &str = "ATOMOS_DESKTOP_KIT_TEST_JOURNAL";

/// What the child hands GTK's label, one after the other: markup whose
/// element is never closed, two texts, as a label parses only a text it
/// does not hold already.
const UNCLOSED: [&str; 2] = ["<b>unclosed", "<i>unclosed"];

/// The child: the writer installed first, saying to the journal at
/// `socket`; then GTK, and a label handed each of [`UNCLOSED`] from one
/// line.
pub(crate) fn the_child_s_gtk_warns(socket: &Path) {
    library::install(
        System::to(socket, "atomos-test")
            .unwrap_or_else(|error| panic!("the journal: {}", atomos_error::said(&error))),
    );
    gtk::init().unwrap_or_else(|error| panic!("GTK: {}", atomos_error::said(&error)));
    let label = gtk::Label::new(None);
    for markup in UNCLOSED {
        label.set_markup(markup);
    }
}

/// The fields of a datagram of journald's native protocol whose every
/// value is text: a line each, its name before the first `=`.
fn fields_of(datagram: &str) -> BTreeMap<&str, &str> {
    datagram
        .lines()
        .filter_map(|line| line.split_once('='))
        .collect()
}

/// Every datagram `socket` holds, as text, until it holds none.
fn datagrams_on(socket: &UnixDatagram) -> Vec<String> {
    let mut datagrams = Vec::new();
    let mut buffer = vec![0; 65_536];
    while let Ok(length) = socket.recv(&mut buffer) {
        datagrams.push(String::from_utf8_lossy(&buffer[..length]).into_owned());
    }
    datagrams
}

/// Verifies: decision 0256's amendment of 2026-12-25 and REQ-SEC-250,
/// with the real output of GTK's. Technique: scenario. Oracle: the datagrams journald
/// takes, read back (`systemd.journal-fields(7)`), and GTK's source: the
/// warning is `gtk_label_set_markup`'s, in `gtklabel.c`.
pub(crate) fn gtk_s_own_warning_is_an_entry_at_gtk_s_place() {
    let directory = atomos_testkit::shallow::directory("desktop-kit-library")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let path = directory.path().join("socket");
    let socket =
        UnixDatagram::bind(&path).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    socket
        .set_nonblocking(true)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let program = std::env::current_exe()
        .unwrap_or_else(|error| panic!("this test's program: {}", atomos_error::said(&error)));
    let ran = Run::new(program)
        .env(JOURNAL_OF_THE_CHILD, &path)
        .output()
        .unwrap_or_else(|error| panic!("the child: {}", atomos_error::said(&error)));
    assert!(ran.status.success(), "{ran:?}");
    let datagrams = datagrams_on(&socket);
    // What GTK was handed is in no entry, though GTK's text wrote it.
    for datagram in &datagrams {
        assert!(!datagram.contains("unclosed"), "{datagram}");
    }
    // What else GTK said as it started -- of a bus the harness's display
    // has none of -- is not this test's.
    let said: Vec<&String> = datagrams
        .iter()
        .filter(|datagram| {
            fields_of(datagram)
                .get("CODE_FUNC")
                .is_some_and(|function| function.starts_with("gtk_label_"))
        })
        .collect();
    assert_eq!(said.len(), 2, "{datagrams:#?}");
    let warned: Vec<BTreeMap<&str, &str>> =
        said.iter().map(|datagram| fields_of(datagram)).collect();
    let first = &warned[0];
    assert_eq!(first.get("PRIORITY"), Some(&"4"), "{first:?}");
    assert_eq!(
        first.get("SYSLOG_IDENTIFIER"),
        Some(&"atomos-test"),
        "{first:?}"
    );
    assert_eq!(first.get("GLIB_DOMAIN"), Some(&"Gtk"), "{first:?}");
    assert!(
        first
            .get("CODE_FILE")
            .is_some_and(|file| file.ends_with("gtklabel.c")),
        "{first:?}"
    );
    assert!(
        first
            .get("CODE_LINE")
            .is_some_and(|line| line.parse::<u32>().is_ok_and(|line| line > 0)),
        "{first:?}"
    );
    assert!(
        first
            .get("CODE_FUNC")
            .is_some_and(|function| function.starts_with("gtk_label_")),
        "{first:?}"
    );
    assert_eq!(
        first.get("MESSAGE"),
        Some(&"a message of Gtk's (its text withheld)"),
        "{first:?}"
    );
    // GLib's own priority field is not said beside the entry's.
    assert_eq!(said[0].matches("PRIORITY=").count(), 1, "{}", said[0]);
    // Both came from the one line of GTK's: one share of the limit.
    for name in ["CODE_FILE", "CODE_LINE", "CODE_FUNC"] {
        assert_eq!(warned[0].get(name), warned[1].get(name), "{name}");
    }
}

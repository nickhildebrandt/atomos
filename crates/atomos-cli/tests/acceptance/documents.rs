// SPDX-License-Identifier: Apache-2.0

//! A person's content and the journal (roadmap M22.439, M22.681;
//! D-20261225-0413; REQ-SEC-250): documents whose names hold a mark -- one
//! random word -- handled on a desktop machine the ways a person handles
//! them, and the mark then found in no field of any entry of the journal,
//! in each store the machine keeps -- in memory, or on its pool -- nor on
//! any process's command line. journald writes the command line of every
//! process that says something into each of its entries (`_CMDLINE`,
//! `systemd.journal-fields(7)`), and `journald.conf(5)` has no setting that
//! leaves it out; so the claim holds where every app is handed its
//! documents over the session's bus, by `org.freedesktop.Application.Open`
//! (decision 0238), never on its command line, and where no program says a
//! document's name, the words a person searched or a path below the home
//! in a line of its own (CONTRIBUTING §12d).
//!
//! The ways: a letter handed to the Text Editor by `Open`, as a launcher
//! hands it, until its session holds it; and the mark searched for as the
//! shell searches, through the central search's provider
//! (`GetInitialResultSet`, `GetResultMetas`), until it finds the document
//! whose name holds it. The apps run at GLib's debug level. The ways of
//! Files -- `Ctrl+O` in its folder, its own search provider -- and a typed
//! command and Chromium, measured, are documentnames' (roadmap M22.439), on
//! the lines that carry its mends of Files, the Archive Manager and the
//! apps' command lines. Trashing, printing, sending and a crash are not
//! handled here: the desktop's image installs the Trash portal's program
//! but nothing that starts it -- no unit, no D-Bus activation of
//! `org.freedesktop.portal.Desktop` -- so the portal's own tests hold its
//! line (`atomos-portal`'s
//! `a_file_handed_over_is_moved_to_the_person_s_trash_with_its_record`
//! finds no part of the file's name in any line); the desktop's machine
//! holds no printer; no app of atomos sends a document; and a crash's
//! record is the crash handler's claim. They join the round with the
//! portal's start (roadmap M22.711). The breaker is an
//! app started by its path with the document as its argument, whose entries
//! the same look finds.
//!
//! The test's own calls hold marks on their command lines -- the shell's
//! over SSH, `busctl`'s -- and say nothing to the journal; each that holds
//! a mark goes to a service already running, since the bus says the command
//! line of a process whose call makes it start a service (dbus-daemon's
//! "Activating via systemd" line).

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::path::Path;
use std::time::Instant;

use atomos_testkit::qemu::Machine;
use atomos_testkit::timeout::Timeout;

use super::desktop::{as_ada, every_app_stopped, quoted, settled};
use super::pooled::as_root;

/// Where the journal keeps its stores: in memory, and on the pool.
const STORES: [&str; 2] = ["/run/log/journal", "/var/log/journal"];

/// The unit the breaker starts an app by its path in.
const BY_PATH: &str = "atomos-documents-by-path.service";

/// Where the documents are, in folders of their own whose names hold no
/// mark.
const NAMED: &str = "/home/ada/Named";

/// What a look read of one of the journal's stores.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Store {
    /// The machine keeps no such store.
    Absent,
    /// Read: how many entries it holds, and how many lines of them hold the
    /// mark.
    Read {
        /// Its entries, each counted by its cursor.
        entries: u64,
        /// The lines of its entries that hold the mark.
        marked: u64,
    },
    /// What the look said of it could not be read.
    Unread,
}

/// What the journal and the processes hold of a mark, read as root.
#[derive(Debug)]
pub(crate) struct Look {
    /// Each store's path and what was read of it.
    pub(crate) stores: Vec<(String, Store)>,
    /// The marked entries' lines that hold the mark, and those that say
    /// whose they are: `_PID`, `_COMM`, `_TRANSPORT`, `SYSLOG_IDENTIFIER`.
    pub(crate) fields: Vec<String>,
    /// Each process whose command line holds the mark: its ID and its
    /// command line.
    pub(crate) processes: Vec<String>,
    /// All of it, for a failure's message.
    pub(crate) said: String,
}

impl Look {
    /// What the journal and the processes of the machine reached through
    /// `port` by root's key `root` hold of `mark`, once journald has
    /// written what it was sent (`journalctl --sync`): every entry of each
    /// store the machine keeps, every user's journal among them, counted by
    /// its cursor and its lines that hold the mark; the marked entries'
    /// lines; and every process's command line but the look's own shell's,
    /// which holds the mark in its script.
    pub(crate) fn of(port: u16, root: &Path, mark: &str) -> Self {
        let stores = STORES.join(" ");
        let said = as_root(
            port,
            root,
            &format!(
                "m='{mark}'; journalctl --sync; \
                 for store in {stores}; do \
                   if [ -d \"$store\" ]; then \
                     exported=$(journalctl -D \"$store\" --no-pager --output=export) && \
                     echo \"store $store $(printf '%s\\n' \"$exported\" | grep -ac '^__CURSOR=') \
                       $(printf '%s\\n' \"$exported\" | grep -ac \"$m\")\" \
                       || echo \"store $store unread\"; \
                   else echo \"store $store none\"; fi; \
                 done; \
                 echo fields:; \
                 journalctl --merge --no-pager --output=export | awk -v RS= -v m=\"$m\" \
                   'index($0, m)' | grep -a -e \"$m\" -e '^_PID=' -e '^_COMM=' \
                   -e '^_TRANSPORT=' -e '^SYSLOG_IDENTIFIER=' | cut -c1-240; \
                 echo processes:; \
                 for p in /proc/[0-9]*; do \
                   [ \"${{p#/proc/}}\" = \"$$\" ] && continue; \
                   c=$(tr '\\0' ' ' < \"$p/cmdline\" 2>/dev/null); \
                   case \"$c\" in *\"$m\"*) echo \"${{p#/proc/}} $c\" | cut -c1-240;; esac; \
                 done; \
                 echo end"
            ),
        );
        Self::read(&said)
    }

    /// What [`Look::of`] said, read.
    fn read(said: &str) -> Self {
        let mut stores = Vec::new();
        let mut fields = Vec::new();
        let mut processes = Vec::new();
        let mut part = "";
        for line in said.lines() {
            match line {
                "fields:" | "processes:" | "end" => part = line,
                _ if part.is_empty() => {
                    if let Some((name, words)) = line
                        .strip_prefix("store ")
                        .map(|rest| rest.split_whitespace().collect::<Vec<_>>())
                        .as_deref()
                        .and_then(<[&str]>::split_first)
                    {
                        let store = match *words {
                            ["none"] => Store::Absent,
                            [entries, marked] => match (entries.parse(), marked.parse()) {
                                (Ok(entries), Ok(marked)) => Store::Read { entries, marked },
                                _ => Store::Unread,
                            },
                            _ => Store::Unread,
                        };
                        stores.push(((*name).to_owned(), store));
                    }
                }
                _ if part == "fields:" => fields.push(line.to_owned()),
                _ if part == "processes:" => processes.push(line.to_owned()),
                _ => {}
            }
        }
        Self {
            stores,
            fields,
            processes,
            said: said.to_owned(),
        }
    }

    /// Whether every store was read or is absent, at least one was read and
    /// holds entries, the mark is in none of them, and on no process's
    /// command line: a look that read nothing holds nothing to say.
    pub(crate) fn holds_nothing(&self) -> bool {
        self.stores.len() == STORES.len()
            && self
                .stores
                .iter()
                .any(|(_, store)| matches!(store, Store::Read { entries, .. } if *entries > 0))
            && self
                .stores
                .iter()
                .all(|(_, store)| matches!(store, Store::Absent | Store::Read { marked: 0, .. }))
            && self.fields.is_empty()
            && self.processes.is_empty()
    }
}

/// The Text Editor's session, which names each document it holds.
fn editor_session() -> String {
    let identifier = atomos_programs::TEXT_EDITOR
        .identifier
        .expect("the Text Editor's identifier");
    format!("~/.local/share/{identifier}/session.json")
}

/// Waits until the Text Editor's session names a document whose name
/// ends in `ending`, looking again each time the screen settled.
fn opened_in_the_editor(machine: &Machine, port: u16, key: &Path, ending: &str) {
    let session = editor_session();
    let deadline = Instant::now() + Timeout::Start.duration();
    loop {
        let state = as_ada(
            port,
            key,
            &format!("grep -q -- '{ending}' {session} 2>/dev/null && echo held || echo waiting"),
            "the Text Editor's session",
        );
        if state.ends_with("held\n") {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "the Text Editor was handed no document ending in {ending}: {state}"
        );
        let _ = settled(machine, "the next try");
    }
}

/// Opens `uri` in the app `identifier`, which runs, by `Open`, as a
/// launcher does.
fn handed_by_open(port: u16, key: &Path, identifier: &str, uri: &str) {
    as_ada(
        port,
        key,
        &format!(
            "busctl --user --timeout={} call {identifier} {} org.freedesktop.Application Open \
             'asa{{sv}}' 1 '{uri}' 0",
            Timeout::Start.duration().as_secs(),
            atomos_activation::object_path(identifier)
        ),
        "the app was not handed the document",
    );
}

/// The identifier of the app `program`.
fn identifier(program: &atomos_programs::Program) -> &'static str {
    program.identifier.expect("an app's identifier").word()
}

/// The unit of the app `program`.
fn app_unit(program: &atomos_programs::Program) -> String {
    atomos_app_id::app_unit(identifier(program))
}

/// The documents, each holding `mark` in its name, in folders of
/// [`NAMED`]: a letter for the Text Editor and a report for the search.
fn documents_written(port: u16, key: &Path, mark: &str) {
    as_ada(
        port,
        key,
        &format!(
            "mkdir -p {NAMED}/Letter {NAMED}/Found && \
             printf 'a letter\\n' > {NAMED}/Letter/{mark}-letter.txt && \
             printf 'a report\\n' > {NAMED}/Found/{mark}-found.txt"
        ),
        "the documents could not be written",
    );
}

/// Broken: the Text Editor started by its path, the letter whose name
/// holds `mark` its argument, at the debug level the apps above ran at;
/// the same look finds the name in its entries' `_CMDLINE`.
fn started_by_its_path(machine: &Machine, port: u16, key: &Path, root: &Path, mark: &str) {
    as_ada(
        port,
        key,
        &format!(
            "systemctl --user stop '{}' && \
             systemd-run --user --quiet --unit={BY_PATH} --slice=app.slice \
             --description='an app started by its path' \
             {} {NAMED}/Letter/{mark}-letter.txt",
            app_unit(&atomos_programs::TEXT_EDITOR),
            atomos_programs::TEXT_EDITOR.path
        ),
        "the Text Editor could not be started by its path",
    );
    let deadline = Instant::now() + Timeout::Start.duration();
    let broken = loop {
        let broken = Look::of(port, root, mark);
        if !broken.fields.is_empty() || Instant::now() >= deadline {
            break broken;
        }
        let _ = settled(machine, "the app started by its path");
    };
    println!("an app started by its path:\n{}", broken.said);
    assert!(
        broken
            .fields
            .iter()
            .any(|line| line.starts_with("_CMDLINE=") && line.contains(mark))
            && !broken.processes.is_empty(),
        "the look did not find the name an app started by its path holds:\n{}",
        broken.said
    );
    as_ada(
        port,
        key,
        &format!("systemctl --user stop {BY_PATH}; rm -r {NAMED}"),
        "the documents could not be taken away",
    );
}

/// A new mark: a word no machine holds before the test puts it there.
fn mark() -> String {
    format!(
        "atomos-document-mark-{:x}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("after the epoch")
            .as_nanos()
    )
}

/// The central search, as the shell calls its provider.
const SEARCH: &str = "de.ts13.atomos.Search /de/ts13/atomos/Search";

/// A service -- the central search -- running, asked by `call`, which
/// holds no mark, so that no call of the test's that holds one starts it.
fn started_by_a_markless_call(port: u16, key: &Path, call: &str) {
    as_ada(port, key, call, "the service did not answer");
}

/// Opened in the Text Editor by `Open`, as a launcher hands it: the editor
/// started first, so that no call that holds the mark starts it, and
/// waited for until its session holds the letter.
fn opened_in_the_editor_by_open(machine: &Machine, port: u16, key: &Path, mark: &str) {
    let editor = identifier(&atomos_programs::TEXT_EDITOR);
    as_ada(
        port,
        key,
        &format!(
            "systemctl --user start '{}' && busctl --user status {editor} > /dev/null",
            app_unit(&atomos_programs::TEXT_EDITOR)
        ),
        "the Text Editor could not be started",
    );
    handed_by_open(
        port,
        key,
        editor,
        &format!("file://{NAMED}/Letter/{mark}-letter.txt"),
    );
    opened_in_the_editor(machine, port, key, "-letter.txt");
}

/// Searched for as the shell searches: the central search caught up with
/// the home (`CatchUp`, a call that holds no mark), then `mark` as a
/// search's words, which find the report whose name holds it, and the
/// result's name asked as the shell shows it.
fn searched_for(port: u16, key: &Path, mark: &str) {
    let timeout = Timeout::Answer.duration().as_secs();
    started_by_a_markless_call(
        port,
        key,
        &format!(
            "busctl --user --timeout={timeout}s call {SEARCH} de.ts13.atomos.Search.Index1 CatchUp"
        ),
    );
    let provider =
        format!("busctl --user --timeout={timeout}s call {SEARCH} org.gnome.Shell.SearchProvider2");
    let results = as_ada(
        port,
        key,
        &format!("{provider} GetInitialResultSet as 1 '{mark}'"),
        "the central search did not answer",
    );
    let result = results
        .split('"')
        .find(|word| word.ends_with("-found.txt"))
        .unwrap_or_else(|| panic!("the search found no report: {results}"));
    let metas = as_ada(
        port,
        key,
        &format!("{provider} GetResultMetas as 1 '{result}'"),
        "the central search did not name its result",
    );
    assert!(
        metas.contains(&format!("{mark}-found.txt")),
        "the result is not named as the shell shows it: {metas}"
    );
}

/// A document whose name holds a mark, opened in the Text Editor by
/// `Open` and searched for through the central search, the apps saying
/// everything they say at GLib's debug level (`G_MESSAGES_DEBUG=all` in
/// `ada`'s manager's environment, which every app's unit takes): once the
/// apps are stopped and what they said is written, named in no entry of
/// the journal and on no command line; and an app started with the
/// document on its command line, at the same level, says it, which the
/// same look finds. `ada`'s key is `key`, root's `root`.
pub(crate) fn a_document_s_name_is_in_no_entry_however_it_is_handled(
    machine: &Machine,
    port: u16,
    key: &Path,
    root: &Path,
) {
    let mark = mark();
    as_ada(
        port,
        key,
        "systemctl --user set-environment G_MESSAGES_DEBUG=all",
        "the apps' debug level could not be set",
    );
    every_app_stopped(machine, port, key);
    documents_written(port, key, &mark);
    opened_in_the_editor_by_open(machine, port, key, &mark);
    searched_for(port, key, &mark);
    as_ada(
        port,
        key,
        &format!(
            "systemctl --user stop {}",
            quoted(&[app_unit(&atomos_programs::TEXT_EDITOR)])
        ),
        "the Text Editor could not be stopped",
    );
    let look = Look::of(port, root, &mark);
    println!("a document's name opened and searched for:\n{}", look.said);
    assert!(
        look.holds_nothing(),
        "a document's name is in the journal or on a command line:\n{}",
        look.said
    );
    started_by_its_path(machine, port, key, root, &mark);
    as_ada(
        port,
        key,
        "systemctl --user unset-environment G_MESSAGES_DEBUG",
        "the apps' debug level could not be unset",
    );
}

/// Verifies: REQ-SEC-250. Technique: partition. Oracle: specification.
#[test]
fn a_look_is_read_by_its_parts() {
    // Read, entries and no mark, the other store absent: nothing held.
    let look = Look::read(
        "store /run/log/journal 120 0\nstore /var/log/journal none\nfields:\nprocesses:\nend\n",
    );
    assert_eq!(
        look.stores,
        [
            (
                "/run/log/journal".to_owned(),
                Store::Read {
                    entries: 120,
                    marked: 0
                }
            ),
            ("/var/log/journal".to_owned(), Store::Absent),
        ]
    );
    assert!(look.holds_nothing(), "{look:?}");
    // The mark in a store, its fields and a process: each holds something.
    let found = Look::read(
        "store /run/log/journal none\nstore /var/log/journal 9 2\nfields:\n_PID=7\n\
         _CMDLINE=/usr/bin/x m\nprocesses:\n7 /usr/bin/x m \nend\n",
    );
    assert_eq!(found.fields, ["_PID=7", "_CMDLINE=/usr/bin/x m"]);
    assert_eq!(found.processes, ["7 /usr/bin/x m "]);
    assert!(!found.holds_nothing());
    // Nothing read: no store kept, a store with no entries, a store whose
    // reading failed or said what is no count.
    for unread in [
        "store a none\nstore b none\n",
        "store a 0 0\nstore b none\n",
        "store a unread\nstore b 5 0\n",
        "store a 5 x\nstore b 5 0\n",
        "store a 5 0\n",
    ] {
        let look = Look::read(&format!("{unread}fields:\nprocesses:\nend\n"));
        assert!(!look.holds_nothing(), "{unread:?}: {look:?}");
    }
}

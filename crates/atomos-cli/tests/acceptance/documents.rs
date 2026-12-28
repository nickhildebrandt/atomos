// SPDX-License-Identifier: Apache-2.0

//! A document's name and the journal (roadmap M22.439, D-20261225-0413):
//! documents whose names hold a mark -- one random word -- opened on a
//! desktop machine the ways a person opens them, and the mark then found in
//! no field of any entry of the journal, in each store the machine keeps --
//! in memory, or on its pool -- nor on any process's command line.
//! journald writes the command line of every process that says something
//! into each of its entries (`_CMDLINE`, `systemd.journal-fields(7)`), and
//! `journald.conf(5)` has no setting that leaves it out; so the claim holds
//! where every app is handed its documents over the session's bus, by
//! `org.freedesktop.Application.Open`
//! (decision 0238), and never on its command line.
//!
//! The ways: Files, its folder's files opened by `Ctrl+O`, as a person
//! opens them -- a letter in the Text Editor, a parcel in the Archive
//! Manager -- and the person's search service, `atomos-search`, the shell's
//! provider of file names, called as the shell calls it
//! (`GetInitialResultSet`, `ActivateResult`, by `busctl`), which hands a
//! result to Files's action `open-file` -- a report in the Text Editor, a
//! drawer in Files. The shell itself takes no part: the
//! mark is never typed in its overview, whose `Enter` opens the first
//! app's result and no file's, and the shell runs at its own level, so
//! what the shell says of a search is not held here (roadmap M22.439,
//! "Left"). The `OpenURI` portal is
//! served by no image yet (roadmap M22.98); an app's own opener, GTK's
//! launcher, hands an activatable app its document by `Open` through GIO
//! (measurement 0416), and its opener of a person's document that hands
//! one to an app of atomos, the Archive Manager's of a member, ends in
//! `ENOSYS` under its unit on this base (`openat2` under
//! `RestrictSUIDSGID=`, archreview-r64 R64-7, 01-openbeneath's), so it is
//! not opened here. A program a person
//! types with a document's name on its command line is measured apart, and
//! said, as is Chromium, which GIO starts with a path as its argument;
//! and the breaker, an app started by its path with the document as its
//! argument, whose entries the same look finds.
//!
//! The test's own calls hold marks on their command lines -- the shell's
//! over SSH, `busctl`'s -- and say nothing to the journal; each that holds
//! a mark goes to an app already running, since the bus says the command
//! line of a process whose call makes it start a service (dbus-daemon's
//! "Activating via systemd" line).

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::path::Path;
use std::time::Instant;

use atomos_archive::tar::{Format, Header, Writer};
use atomos_testkit::qemu::Machine;
use atomos_testkit::timeout::Timeout;

use super::crashes::mark;
use super::desktop::{as_ada, as_ada_until, every_app_stopped, quoted, settled};
use super::login::handed_as;
use super::pooled::as_root;
use super::search::{CAUGHT_UP, PROVIDER};

/// Where the journal keeps its stores: in memory, and on the pool.
const STORES: [&str; 2] = ["/run/log/journal", "/var/log/journal"];

/// The unit the breaker starts an app by its path in.
const BY_PATH: &str = "atomos-documents-by-path.service";

/// Where the documents are, in folders of their own whose names hold no
/// mark: Files is started by the bus for one.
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

/// Presses each of `chords` -- keys pressed together -- on `machine`, the
/// screen settled before each.
fn chords_pressed(machine: &Machine, chords: &[&[&str]]) {
    for chord in chords {
        let _ = settled(machine, "a key pressed");
        machine
            .press_together(chord)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }
}

/// Waits until the Text Editor's session names a document whose name
/// ends in `ending`, `asked` of the machine -- keys pressed -- while the
/// editor does not run, first and again each time the screen settled
/// without it: input that comes before the app's window holds the focus
/// reaches none, as the desktop's reference pictures find
/// (`held_to_reference`), and once the editor runs it holds the keyboard.
fn opened_in_the_editor(
    machine: &Machine,
    port: u16,
    key: &Path,
    asked: impl Fn(&Machine),
    ending: &str,
) {
    let session = editor_session();
    let editor = app_unit(&atomos_programs::TEXT_EDITOR);
    let deadline = Instant::now() + Timeout::Start.duration();
    loop {
        let state = as_ada(
            port,
            key,
            &format!(
                "systemctl --user is-active '{editor}' || true; \
                 grep -q -- '{ending}' {session} 2>/dev/null && echo held || echo waiting"
            ),
            "the Text Editor's state and session",
        );
        if state.ends_with("held\n") {
            return;
        }
        if !state.starts_with("active\n") {
            asked(machine);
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
    program.identifier.expect("an app's identifier")
}

/// The unit of the app `program`.
fn app_unit(program: &atomos_programs::Program) -> String {
    atomos_peer::unit::app_unit(identifier(program))
}

/// The documents, each holding `mark` in its name, in folders of
/// [`NAMED`]: a letter and a parcel -- a tar archive of a member whose
/// name holds it too -- for Files, a report and a drawer for the search,
/// and a folder for a typed command.
fn documents_written(port: u16, key: &Path, mark: &str) {
    as_ada(
        port,
        key,
        &format!(
            "mkdir -p {NAMED}/Letter {NAMED}/Found/{mark}-drawer {NAMED}/Typed && \
             printf 'a letter\\n' > {NAMED}/Letter/{mark}-letter.txt && \
             printf 'a report\\n' > {NAMED}/Found/{mark}-found.txt"
        ),
        "the documents could not be written",
    );
    let member = b"a member\n";
    let length = u64::try_from(member.len()).expect("a member's length");
    let mut parcel = Writer::new(Vec::new(), Format::Ustar);
    parcel
        .put(
            &Header::file(format!("{mark}-member.txt").as_bytes(), length),
            &mut &member[..],
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let parcel = parcel
        .finish()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let place = format!("{NAMED}/Letter/{mark}-parcel.tar");
    let (written, said) = handed_as("ada", port, key, &format!("cat > {place}"), &parcel);
    assert!(written, "the archive could not be written: {said}");
}

/// From Files: the folder shown, its letter and its parcel selected and
/// opened, as a person does -- the letter in the Text Editor, the parcel in
/// the Archive Manager, each started by the bus for Files's call, and the
/// parcel held open by the Archive Manager's process.
fn from_files(machine: &Machine, port: u16, key: &Path) {
    handed_by_open(
        port,
        key,
        identifier(&atomos_programs::FILES),
        &format!("file://{NAMED}/Letter"),
    );
    opened_in_the_editor(
        machine,
        port,
        key,
        |machine| chords_pressed(machine, &[&["ctrl", "a"], &["ctrl", "o"]]),
        "-letter.txt",
    );
    // The parcel open in the Archive Manager: its process holds the
    // archive, as an archive it shows is held while it is read.
    as_ada_until(
        port,
        key,
        &format!(
            "pid=$(systemctl --user show -P MainPID '{}'); \
             ls -l /proc/$pid/fd 2>/dev/null | grep -c -- '-parcel.tar$' || true",
            app_unit(&atomos_programs::ARCHIVE_MANAGER)
        ),
        "Files opened the parcel in no Archive Manager",
        |held| held.trim() != "0",
    );
}

/// From the person's search service, called as the shell calls it, by
/// `busctl`, once its index has taken in the documents written: for `mark`
/// as a search's terms, then for the report and the drawer chosen, which
/// it hands to Files -- the report opened in the Text Editor, which the bus
/// starts for Files, the drawer in Files, which runs.
fn from_the_search_provider(machine: &Machine, port: u16, key: &Path, mark: &str) {
    as_ada(
        port,
        key,
        &format!(
            "systemctl --user stop '{}'",
            app_unit(&atomos_programs::TEXT_EDITOR)
        ),
        "the Text Editor could not be stopped",
    );
    let provider = format!(
        "busctl --user --timeout={} {PROVIDER}",
        Timeout::Start.duration().as_secs()
    );
    let results = as_ada(
        port,
        key,
        &format!(
            "busctl --user --timeout={}s {CAUGHT_UP} && {provider} GetInitialResultSet as 1 \
             '{mark}'",
            Timeout::Answer.duration().as_secs()
        ),
        "the person's search service did not answer",
    );
    for ending in ["-found.txt", "-drawer"] {
        let identifier = results
            .split('"')
            .find(|word| word.ends_with(ending))
            .unwrap_or_else(|| panic!("the search found nothing ending in {ending}: {results}"));
        as_ada(
            port,
            key,
            &format!("{provider} ActivateResult sasu '{identifier}' 1 '{mark}' 0"),
            "the search's result was not opened",
        );
    }
    opened_in_the_editor(machine, port, key, |_| {}, "-found.txt");
}

/// Typed: a person's command with a document's name whose name holds
/// `typed`, the Text Editor running -- in a unit of `ada`'s manager, with
/// its environment, as the Console's shell runs; its output handed back
/// and not to the journal, as a terminal's is; described, so that the
/// manager does not take its command line for the unit's description --
/// measured, and said.
fn typed_on_a_command_line(port: u16, key: &Path, root: &Path, typed: &str) {
    let ran = as_ada(
        port,
        key,
        &format!(
            "printf 'typed\\n' > {NAMED}/Typed/{typed}.txt && \
             timeout 60 systemd-run --user --quiet --wait --pipe --collect \
             --description='a command typed' {} {NAMED}/Typed/{typed}.txt; \
             echo \"ended $?\"; grep -c -- '{typed}' {} || true",
            atomos_programs::TEXT_EDITOR.path,
            editor_session()
        ),
        "the typed command did not run",
    );
    let looked = Look::of(port, root, typed);
    println!(
        "a document's name typed on a command line, the app running: {ran}\n{}",
        looked.said
    );
}

/// Chromium, which is no activatable app, started by GTK's launcher through
/// GIO with a file's path as its argument: `F1` in the app that holds the
/// keyboard opens its manual page, installed under
/// [`atomos_config::schema::desktop::MANUAL`], in the default browser -- a
/// page of the manual, no person's document, by the way GIO would hand
/// Chromium one -- and what the journal and the processes then hold of the
/// page's path is measured, and said.
fn chromium_given_a_path(machine: &Machine, port: u16, root: &Path) {
    let page = format!("{}/desktop/", atomos_config::schema::desktop::MANUAL);
    chords_pressed(machine, &[&["f1"]]);
    let deadline = Instant::now() + Timeout::Answer.duration();
    let looked = loop {
        let looked = Look::of(port, root, &page);
        if looked
            .fields
            .iter()
            .any(|line| line.starts_with("_CMDLINE=") && line.contains("chromium"))
            || Instant::now() >= deadline
        {
            break looked;
        }
        let _ = settled(machine, "Chromium given a path");
    };
    println!(
        "Chromium given a manual page's path by GIO: {} entries' lines hold it\n{}",
        looked.fields.len(),
        looked.said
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

/// A document whose name holds a mark, opened from Files and through the
/// person's search service, called as the shell calls it, the apps saying
/// everything they say at GLib's debug
/// level (`G_MESSAGES_DEBUG=all` in `ada`'s manager's environment, which
/// every app's unit takes): once the apps are stopped and what they said
/// is written, named in no entry of the journal and on no command line;
/// one a person types is measured, as is Chromium given a path; and an
/// app started with the document on its command line, at the same level,
/// says it, which the same look finds. `ada`'s key is `key`, root's `root`.
pub(crate) fn a_document_s_name_is_in_no_entry_however_it_is_opened(
    machine: &Machine,
    port: u16,
    key: &Path,
    root: &Path,
) {
    let (mark, typed) = (mark("document"), mark("typed"));
    let apps = [
        app_unit(&atomos_programs::TEXT_EDITOR),
        app_unit(&atomos_programs::ARCHIVE_MANAGER),
        app_unit(&atomos_programs::FILES),
    ];
    as_ada(
        port,
        key,
        "systemctl --user set-environment G_MESSAGES_DEBUG=all",
        "the apps' debug level could not be set",
    );
    every_app_stopped(machine, port, key);
    documents_written(port, key, &mark);
    from_files(machine, port, key);
    from_the_search_provider(machine, port, key, &mark);
    as_ada(
        port,
        key,
        &format!("systemctl --user stop {}", quoted(&apps)),
        "the apps could not be stopped",
    );
    let look = Look::of(port, root, &mark);
    println!(
        "a document's name opened from Files and the person's search:\n{}",
        look.said
    );
    assert!(
        look.holds_nothing(),
        "a document's name is in the journal or on a command line:\n{}",
        look.said
    );
    as_ada(
        port,
        key,
        &format!("systemctl --user start {}", quoted(&apps[..1])),
        "the Text Editor could not be started again",
    );
    typed_on_a_command_line(port, key, root, &typed);
    chromium_given_a_path(machine, port, root);
    started_by_its_path(machine, port, key, root, &mark);
    as_ada(
        port,
        key,
        "systemctl --user unset-environment G_MESSAGES_DEBUG",
        "the apps' debug level could not be unset",
    );
}

/// Verifies: REQ-SEC-238. Technique: partition. Oracle: specification.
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

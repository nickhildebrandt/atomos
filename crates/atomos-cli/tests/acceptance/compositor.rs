// SPDX-License-Identifier: Apache-2.0

//! The compositor's entries in a booted machine's journal, found by the
//! catalogue's message each is an instance of
//! (`atomos_journal::message::compositor`) -- by its `MESSAGE_ID`, or by
//! the name at the head of its text where it said it on its stream, through
//! the one function that finds an entry's identity
//! (`atomos_journal::identity`) -- and never by its prose (decision 0256).
//! The console, to which journald forwards an entry's text after the
//! program's name, never says which message an entry is, so a test reads
//! them with `journalctl` as root ([`read_by_root`], [`read_through`]), and waits
//! for one as the console grows ([`awaited`]), each growth the event it is
//! asked again on.

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

use atomos_journal::entry::FieldName;
use atomos_journal::identity::{self, Read};
use atomos_journal::message::compositor::FIELDS;
use atomos_json::Value;
use atomos_testkit::qemu::{Machine, Unheard, plain};
use serde::Deserialize;

use super::login::logged_in_as;

/// The name the compositor says its entries under, `SYSLOG_IDENTIFIER`, so
/// that an entry of another program's with the same identity -- none is --
/// is not taken for one of its. Never `_EXE`: journald keeps what it read
/// of a process for a while, and stamps the entries a compositor says just
/// after its start, the one that serves among them, with the program it
/// was before its exec, systemd's executor.
pub(crate) const IDENTIFIER: &str = "atomos-compositor";

/// How the console names a line of the compositor's, before its process:
/// its program's name, which journald forwards with each entry's text --
/// the program's identity, never its prose.
pub(crate) const ON_THE_CONSOLE: &str = "atomos-compositor[";

/// One entry of the compositor's, as `journalctl --output=json` writes it
/// with the fields [`query`] asks for, its message found
/// ([`written_entries`]).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub(crate) struct CompositorEntry {
    /// Its `MESSAGE_ID`, where it was said natively.
    #[serde(rename = "MESSAGE_ID", default)]
    id: Option<String>,
    /// The program that said it, `SYSLOG_IDENTIFIER`.
    #[serde(rename = "SYSLOG_IDENTIFIER", default)]
    identifier: Option<String>,
    /// The catalogue's message it is an instance of, as
    /// `atomos_journal::identity` finds it.
    #[serde(skip)]
    message: Option<&'static atomos_catalogue::Entry>,
    /// Its text, without the name a stream's entry says at its head.
    #[serde(rename = "MESSAGE")]
    pub(crate) text: String,
    /// The process that said it.
    #[serde(rename = "_PID", default)]
    pub(crate) pid: String,
    /// The time since the boot it was written at, in microseconds, by the
    /// clock the console stamps its lines by.
    #[serde(rename = "__MONOTONIC_TIMESTAMP")]
    monotonic: String,
    /// Every other field journalctl wrote, the compositor's own
    /// ([`FIELDS`]) among them: a string, or an array of the values of a
    /// field said more than once.
    #[serde(flatten)]
    fields: BTreeMap<String, Value>,
}

impl CompositorEntry {
    /// An entry of `message` saying `text`, with no process and no time: a
    /// case of a test of what reads entries.
    #[must_use]
    pub(crate) fn said(message: &atomos_catalogue::Entry, text: &str) -> Self {
        Self {
            id: Some(atomos_journal::message::id(message)),
            identifier: Some(IDENTIFIER.to_owned()),
            message: atomos_journal::message::all()
                .find(|(_, found)| found.id == message.id)
                .map(|(_, found)| found),
            text: text.to_owned(),
            pid: String::new(),
            monotonic: String::new(),
            fields: BTreeMap::new(),
        }
    }

    /// The values of its field `name`, in the order said: none where it
    /// has none.
    #[must_use]
    pub(crate) fn field(&self, name: &FieldName) -> Vec<&str> {
        match self.fields.get(name.word()) {
            Some(Value::String(value)) => vec![value.as_str()],
            Some(Value::Array(values)) => values.iter().filter_map(Value::as_str).collect(),
            _ => Vec::new(),
        }
    }

    /// Whether it is an instance of `message`.
    #[must_use]
    pub(crate) fn is(&self, message: &atomos_catalogue::Entry) -> bool {
        self.message.is_some_and(|found| found.id == message.id)
    }

    /// The name of the catalogue's message it is an instance of, where the
    /// catalogue holds one of its identifier: what a reader of a failure
    /// is shown beside its text.
    #[must_use]
    pub(crate) fn name(&self) -> &'static str {
        self.message.map_or("-", |message| message.id)
    }

    /// Its message found through `atomos_journal::identity`, and its text
    /// without the name a stream's entry says at its head.
    fn identified(mut self) -> Self {
        let found = identity::identity(&Read {
            id: self.id.as_deref(),
            identifier: self.identifier.as_deref(),
            text: &self.text,
        })
        .map(|found| (found.message, found.text.to_owned()));
        if let Some((message, text)) = found {
            self.message = Some(message);
            self.text = text;
        }
        self
    }

    /// The time since the boot it was written at, as the console's stamp
    /// says one ([`atomos_testkit::timed::kernel_time`]).
    #[must_use]
    pub(crate) fn at(&self) -> Option<Duration> {
        self.monotonic.parse().ok().map(Duration::from_micros)
    }
}

/// Entries as a reader of a failure is shown them: a line each, the time
/// since the boot, the message's name and the text.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Listing<'a>(pub(crate) &'a [CompositorEntry]);

impl std::fmt::Display for Listing<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for (index, entry) in self.0.iter().enumerate() {
            if index > 0 {
                formatter.write_str("\n")?;
            }
            write!(
                formatter,
                "[{:>12.6}] [{}] {}",
                entry.at().unwrap_or_default().as_secs_f64(),
                entry.name(),
                entry.text
            )?;
        }
        Ok(())
    }
}

/// The first of `entries` that is an instance of `message`.
#[must_use]
pub(crate) fn first<'a>(
    entries: &'a [CompositorEntry],
    message: &atomos_catalogue::Entry,
) -> Option<&'a CompositorEntry> {
    entries.iter().find(|entry| entry.is(message))
}

/// The entries of `entries` that are instances of `message`, in order.
#[must_use]
pub(crate) fn of<'a>(
    entries: &'a [CompositorEntry],
    message: &atomos_catalogue::Entry,
) -> Vec<&'a CompositorEntry> {
    entries.iter().filter(|entry| entry.is(message)).collect()
}

/// The script that writes the compositor's entries of this boot, oldest
/// first, one JSON object a line ([`CompositorEntry`]) with what tells
/// each one's message (`MESSAGE_ID`, `SYSLOG_IDENTIFIER`, `MESSAGE`) and the
/// compositor's own fields ([`FIELDS`]); nothing where there is none. Which
/// message an entry is the reader asks ([`entries_of`]): a stream's entry
/// carries no `MESSAGE_ID` for journalctl to match.
#[must_use]
pub(crate) fn query() -> String {
    query_where("-b")
}

/// [`query`], of the entries `selection` -- journalctl's options and
/// matches: a boot, `--after-cursor=`, `_PID=` -- selects.
#[must_use]
pub(crate) fn query_where(selection: &str) -> String {
    let compositor_s = FIELDS;
    let fields: Vec<&str> = compositor_s.iter().map(FieldName::word).collect();
    format!(
        "journalctl -q --no-pager --all -o json \
         --output-fields=MESSAGE_ID,MESSAGE,SYSLOG_IDENTIFIER,_PID,{} {selection} \
         SYSLOG_IDENTIFIER={IDENTIFIER} || true",
        fields.join(",")
    )
}

/// The entries of `written`, what [`query`] wrote, each with its message
/// found ([`CompositorEntry::is`]): each line that is one JSON object of an
/// entry's. A line of another's -- SSH's warning -- and an entry whose text
/// is not UTF-8, which journalctl writes as its bytes, are none.
#[must_use]
pub(crate) fn written_entries(written: &str) -> Vec<CompositorEntry> {
    written
        .lines()
        .filter(|line| line.starts_with('{'))
        .filter_map(|line| atomos_json::from_str::<CompositorEntry>(line).ok())
        .map(CompositorEntry::identified)
        .collect()
}

/// The entries of `written` ([`written_entries`]) that are instances of any
/// of `messages`; every one where `messages` is empty.
#[must_use]
pub(crate) fn entries_of(
    written: &str,
    messages: &[&atomos_catalogue::Entry],
) -> Vec<CompositorEntry> {
    let mut entries = written_entries(written);
    if !messages.is_empty() {
        entries.retain(|entry| messages.iter().any(|message| entry.is(message)));
    }
    entries
}

/// The entries of any of `messages`, oldest first, read by root on the
/// machine reached through `port` with `root`'s key; `None` where root
/// could not log in -- a machine whose SSH is not up yet.
#[must_use]
pub(crate) fn read_by_root(
    port: u16,
    root: &Path,
    messages: &[&atomos_catalogue::Entry],
) -> Option<Vec<CompositorEntry>> {
    let (ran, said) = logged_in_as("root", port, root, &query());
    ran.then(|| entries_of(&said, messages))
}

/// The entries of any of `messages`, oldest first, that `as_root` -- a
/// script run by root on the machine, held to have run -- reads.
#[must_use]
pub(crate) fn read_through(
    as_root: &dyn Fn(&str) -> String,
    messages: &[&atomos_catalogue::Entry],
) -> Vec<CompositorEntry> {
    entries_of(&as_root(&query()), messages)
}

/// Waits within `patience` until the entries of any of `messages` the
/// machine reached through `port` holds, read by root with `root`'s key
/// ([`read_by_root`]), are `enough`, and answers them. journald forwards each entry
/// to `machine`'s console as it writes it, after the program's name
/// ([`ON_THE_CONSOLE`]): they are read again each time the console holds
/// more lines of the compositor's, and, as long as root could not log in,
/// at each growth of the console. A wait during a boot that is measured
/// waits for the compositor's line on the console first (as
/// `desktop::served` does), so that nothing is asked over SSH before it.
///
/// # Panics
///
/// Where the wait ends without them, naming the messages.
#[must_use]
#[track_caller]
pub(crate) fn awaited(
    machine: &Machine,
    (port, root): (u16, &Path),
    messages: &[&atomos_catalogue::Entry],
    patience: Duration,
    enough: impl Fn(&[CompositorEntry]) -> bool,
) -> Vec<CompositorEntry> {
    awaited_watching(machine, (port, root), (messages, patience), enough, |_| {})
}

/// [`awaited`], with `watching` shown the console each time the wait looks
/// at it, before the entries are read: what notes when a line of it came.
///
/// # Panics
///
/// Where the wait ends without them, naming the messages.
#[must_use]
#[track_caller]
pub(crate) fn awaited_watching(
    machine: &Machine,
    (port, root): (u16, &Path),
    (messages, patience): (&[&atomos_catalogue::Entry], Duration),
    enough: impl Fn(&[CompositorEntry]) -> bool,
    watching: impl Fn(&str),
) -> Vec<CompositorEntry> {
    let names: Vec<&str> = messages.iter().map(|message| message.id).collect();
    match tried(
        machine,
        (port, root),
        (messages, patience),
        enough,
        watching,
    ) {
        Ok(found) => found,
        Err((unheard, _)) => panic!(
            "{}",
            unheard.told(&format!("the compositor's entries of {names:?}"))
        ),
    }
}

/// [`awaited`], for a caller to whom the wait ending without them is an
/// answer too: the entries read last either way, and how the wait ended
/// where they were not `enough`.
///
/// # Errors
///
/// Where the wait ends without them: how it ended, and the entries read
/// last.
pub(crate) fn try_awaited(
    machine: &Machine,
    (port, root): (u16, &Path),
    (messages, patience): (&[&atomos_catalogue::Entry], Duration),
    enough: impl Fn(&[CompositorEntry]) -> bool,
) -> Result<Vec<CompositorEntry>, (Unheard, Vec<CompositorEntry>)> {
    tried(machine, (port, root), (messages, patience), enough, |_| {})
}

/// The wait of [`awaited_watching`] and [`try_awaited`].
fn tried(
    machine: &Machine,
    (port, root): (u16, &Path),
    (messages, patience): (&[&atomos_catalogue::Entry], Duration),
    enough: impl Fn(&[CompositorEntry]) -> bool,
    watching: impl Fn(&str),
) -> Result<Vec<CompositorEntry>, (Unheard, Vec<CompositorEntry>)> {
    let seen = Cell::new(None);
    let found = RefCell::new(Vec::new());
    let refused = Cell::new(None);
    let waited = machine.try_waiting_for(patience, |said| {
        watching(said);
        let lines = plain(said).matches(ON_THE_CONSOLE).count();
        let grown = refused.get().is_some_and(|length| length != said.len());
        if seen.get() == Some(lines) && !grown {
            return false;
        }
        let Some(entries) = read_by_root(port, root, messages) else {
            refused.set(Some(said.len()));
            return false;
        };
        refused.set(None);
        seen.set(Some(lines));
        let enough = enough(&entries);
        *found.borrow_mut() = entries;
        enough
    });
    match waited {
        Ok(_) => Ok(found.into_inner()),
        Err(unheard) => Err((unheard, found.into_inner())),
    }
}

#[cfg(test)]
mod tests {
    use atomos_journal::message::compositor::{
        COMPOSITOR_SERVING, COMPOSITOR_STOPPING, OUTPUT, OUTPUT_SIZE, SOCKET,
    };

    use super::{IDENTIFIER, entries_of, first, of, query, written_entries};

    /// Verifies: decision 0256 (an entry read by its identity, its text
    /// whole, its fields apart). Technique: example -- an entry, SSH's warning beside it, and
    /// one whose text journalctl wrote as bytes. Oracle: journalctl(1)'s
    /// JSON form, each field a string, the monotonic time in microseconds.
    #[test]
    fn an_entry_is_read_by_its_identity_with_its_text_and_time() {
        let id = atomos_journal::message::id(&COMPOSITOR_SERVING);
        let written = format!(
            "Warning: Permanently added '[127.0.0.1]:2222' (ED25519)\n\
             {{\"__CURSOR\":\"s=1\",\"__MONOTONIC_TIMESTAMP\":\"12345678\",\"_BOOT_ID\":\"b\",\
             \"MESSAGE_ID\":\"{id}\",\"MESSAGE\":\"serving wayland-1 on Virtual-1\",\
             \"_PID\":\"612\",\"ATOMOS_COMPOSITOR_SOCKET\":\"wayland-1\",\
             \"ATOMOS_COMPOSITOR_OUTPUT\":[\"Virtual-1\",\"Virtual-2\"]}}\n\
             {{\"__MONOTONIC_TIMESTAMP\":\"1\",\"MESSAGE_ID\":\"{id}\",\"MESSAGE\":[255]}}\n\
             {{\"__MONOTONIC_TIMESTAMP\":\"2\",\"SYSLOG_IDENTIFIER\":\"{IDENTIFIER}\",\
             \"MESSAGE\":\"[compositor-stopping] stopping, as SIGTERM asked\"}}\n"
        );
        let entries = written_entries(&written);
        assert_eq!(entries.len(), 2, "{entries:?}");
        let serving = first(&entries, &COMPOSITOR_SERVING).expect("its entry");
        assert_eq!(serving.text, "serving wayland-1 on Virtual-1");
        assert_eq!(serving.pid, "612");
        assert_eq!(serving.at().map(|at| at.as_micros()), Some(12_345_678));
        assert_eq!(serving.name(), "compositor-serving");
        // A field said once is a string, one said more than once an array;
        // one not said, none.
        assert_eq!(serving.field(&SOCKET), ["wayland-1"]);
        assert_eq!(serving.field(&OUTPUT), ["Virtual-1", "Virtual-2"]);
        assert_eq!(serving.field(&OUTPUT_SIZE), Vec::<&str>::new());
        // The same message said on its stream: found by the name at the
        // head of its text, which its text is then without.
        let stopping = of(&entries, &COMPOSITOR_STOPPING);
        assert_eq!(
            stopping
                .iter()
                .map(|entry| (entry.name(), entry.text.as_str()))
                .collect::<Vec<_>>(),
            [("compositor-stopping", "stopping, as SIGTERM asked")]
        );
        assert_eq!(
            entries_of(&written, &[&COMPOSITOR_SERVING]),
            std::slice::from_ref(serving)
        );
        let asked = query();
        assert!(!asked.contains("MESSAGE_ID="), "{asked}");
        assert!(
            asked.contains("MESSAGE_ID,MESSAGE,SYSLOG_IDENTIFIER,"),
            "{asked}"
        );
        assert!(asked.contains(",ATOMOS_COMPOSITOR_SOCKET,"), "{asked}");
    }
}

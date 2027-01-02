// SPDX-License-Identifier: GPL-3.0-or-later

//! The store kept on disk, so that a log-out, a restart or a crash of the
//! daemon loses none of it (desktop-quality ST-4): Do Not Disturb, the next
//! number and every notification, in `$XDG_STATE_HOME/atomos/notifications`.
//!
//! The file is lines of tab-separated fields, the first line naming the
//! format; a field's backslash, tab, carriage return and newline are
//! escaped with a backslash. It is written whole to a file beside it,
//! synced, and renamed over the old one, so that a crash leaves the old
//! file or the new, never half of one. A file that cannot be read is said
//! and the store starts empty; the next write replaces it.
//!
//! A store written and read back is the store that was written, but for
//! two things: every field is kept as it is held, each within its bound
//! already, so reading changes none of them; a transient notification is
//! not written -- it is never kept (`store`), and lives only as long as its
//! banner -- and neither is who sent a notification. A sender is a
//! connection's unique bus name, which the bus gives again to another
//! process once the connection is gone; a notification read back belongs
//! to no sender ([`Origin`]). Every field bounded, a store of [`KEPT`]
//! notifications fits [`FILE_BYTES`] whatever they hold.
//!
//! When it is written is the program's: at most once a second, a change
//! written within a second of it ([`crate::pacing`]).

use std::fs::{self, File};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};

use atomos_journal::Priority;
use atomos_journal::message::notifications::NOTIFICATIONS_RECORD_NOT_READ;
use atomos_syscall_process::replacement::{Attributes, Existing, replace};

#[cfg(doc)]
use crate::store::KEPT;
use crate::store::{Notification, Origin, Store, Urgency};

/// The first line: the format, by its name alone -- no number of a form, as
/// none is written before 1.0 (Q-535).
pub const HEADER: &str = "atomos-notifications";

/// The most bytes read: a larger file is refused unread.
pub const FILE_BYTES: u64 = 4 << 20;

/// Why a record could not be read or written. The file is named by its
/// role, never by its path, which is below the person's home and which the
/// journal does not hold (CONTRIBUTING §12d).
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The file could not be read or written.
    #[error("the notifications' record could not be {action}")]
    Io {
        /// What was done.
        action: &'static str,
        /// Why.
        #[source]
        source: io::Error,
    },
    /// The file is larger than [`FILE_BYTES`].
    #[error("the notifications' record holds {bytes} bytes, more than the {FILE_BYTES} it may")]
    Large {
        /// How large it is.
        bytes: u64,
    },
    /// The file is not of the format.
    #[error("the notifications' record is not of its format")]
    Malformed {
        /// Where and why.
        #[source]
        source: Malformed,
    },
}

/// Why a text is not a record: its first line not of the format.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("line {line}: {why}")]
pub struct Malformed {
    /// The line, from 1.
    pub line: usize,
    /// What is wrong with it.
    pub why: String,
}

/// Where the record is kept: under `state`, the person's
/// `$XDG_STATE_HOME`.
#[must_use]
pub fn path(state: &Path) -> PathBuf {
    state.join("atomos").join("notifications")
}

/// `store` as the file holds it.
#[must_use]
pub fn written(store: &Store) -> String {
    let mut out = format!(
        "{HEADER}\ndnd\t{}\nnext\t{}\n",
        u8::from(store.do_not_disturb()),
        store.next()
    );
    for kept in store.notifications().iter().filter(|kept| !kept.transient) {
        let (kind, name) = match &kept.origin {
            Origin::Freedesktop { .. } => ("f", ""),
            Origin::Gtk { id, .. } => ("g", id.as_str()),
        };
        let mut fields = vec![
            "n".to_owned(),
            kept.id.to_string(),
            u8::from(kept.unread).to_string(),
            kept.urgency.byte().to_string(),
            u8::from(kept.resident).to_string(),
            kept.time_us.to_string(),
            kind.to_owned(),
            escaped(name),
            escaped(&kept.app_name),
            escaped(&kept.app_id),
            escaped(&kept.summary),
            escaped(&kept.body),
            escaped(&kept.icon),
            kept.default_action
                .as_deref()
                .map_or_else(String::new, |key| format!("+{}", escaped(key))),
        ];
        for (key, label) in &kept.actions {
            fields.push(escaped(key));
            fields.push(escaped(label));
        }
        out.push_str(&fields.join("\t"));
        out.push('\n');
    }
    out
}

/// The store `text` holds.
///
/// # Errors
///
/// [`Malformed`] for the first line not of the format.
pub fn read(text: &str) -> Result<Store, Malformed> {
    let malformed = |line: usize, why: &str| Malformed {
        line,
        why: why.to_owned(),
    };
    // Split at line feeds alone: a carriage return is a byte of its line,
    // so that the first line is exactly the format's name.
    let mut lines = text
        .split_terminator('\n')
        .enumerate()
        .map(|(index, line)| (index + 1, line));
    if lines.next().map(|(_, line)| line) != Some(HEADER) {
        return Err(malformed(1, &format!("the first line is not {HEADER:?}")));
    }
    let mut do_not_disturb = false;
    let mut next = 1;
    let mut notifications = Vec::new();
    for (number, line) in lines {
        let fields: Vec<&str> = line.split('\t').collect();
        match fields.as_slice() {
            ["dnd", value] => {
                do_not_disturb = flag(value).ok_or_else(|| malformed(number, "dnd is 0 or 1"))?;
            }
            ["next", value] => {
                next = value
                    .parse()
                    .map_err(|_| malformed(number, "next is a number"))?;
            }
            ["n", ..] => {
                let kept = notification(&fields)
                    .ok_or_else(|| malformed(number, "a notification's fields"))?;
                if notifications
                    .iter()
                    .any(|before: &Notification| before.id == kept.id)
                {
                    return Err(malformed(number, "a number held twice"));
                }
                notifications.push(kept);
            }
            _ => return Err(malformed(number, "no line of the format")),
        }
    }
    Ok(Store::of(notifications, next, do_not_disturb))
}

/// A notification's line read, its fields split.
fn notification(fields: &[&str]) -> Option<Notification> {
    let [
        _,
        id,
        unread,
        urgency,
        resident,
        time,
        kind,
        name,
        app_name,
        app_id,
        summary,
        body,
        icon,
        default,
        actions @ ..,
    ] = fields
    else {
        return None;
    };
    if actions.len() % 2 != 0 {
        return None;
    }
    // A notification of the specification's has no name of its own.
    let origin = match (*kind, *name) {
        ("f", "") => Origin::Freedesktop { sender: None },
        ("g", name) => Origin::Gtk {
            sender: None,
            id: unescaped(name)?,
        },
        _ => return None,
    };
    let default_action = match *default {
        "" => None,
        key => Some(unescaped(key.strip_prefix('+')?)?),
    };
    Some(Notification {
        id: id.parse().ok().filter(|id| *id != 0)?,
        app_name: unescaped(app_name)?,
        app_id: unescaped(app_id)?,
        summary: unescaped(summary)?,
        body: unescaped(body)?,
        icon: unescaped(icon)?,
        default_action,
        actions: actions
            .as_chunks::<2>()
            .0
            .iter()
            .map(|[key, label]| Some((unescaped(key)?, unescaped(label)?)))
            .collect::<Option<_>>()?,
        urgency: Urgency::of(urgency.parse().ok()?),
        resident: flag(resident)?,
        transient: false,
        time_us: time.parse().ok()?,
        unread: flag(unread)?,
        origin,
    })
}

fn flag(value: &str) -> Option<bool> {
    match value {
        "0" => Some(false),
        "1" => Some(true),
        _ => None,
    }
}

/// `text` with its backslashes, tabs, carriage returns and newlines
/// escaped.
fn escaped(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for character in text.chars() {
        match character {
            '\\' => out.push_str("\\\\"),
            '\t' => out.push_str("\\t"),
            '\r' => out.push_str("\\r"),
            '\n' => out.push_str("\\n"),
            other => out.push(other),
        }
    }
    out
}

/// `text` unescaped; `None` where an escape is not one of the four.
fn unescaped(text: &str) -> Option<String> {
    let mut out = String::with_capacity(text.len());
    let mut characters = text.chars();
    while let Some(character) = characters.next() {
        if character != '\\' {
            out.push(character);
            continue;
        }
        out.push(match characters.next()? {
            '\\' => '\\',
            't' => '\t',
            'r' => '\r',
            'n' => '\n',
            _ => return None,
        });
    }
    Some(out)
}

/// `result`, its error said as the step `action` on the record.
fn step<T>(result: Result<T, io::Error>, action: &'static str) -> Result<T, Error> {
    result.map_err(|source| Error::Io { action, source })
}

/// The store kept at `path`: empty where there is no file.
///
/// # Errors
///
/// Where the file cannot be read, is too large or is not of the format.
pub fn load(path: &Path) -> Result<Store, Error> {
    let file = match File::open(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Store::default()),
        opened => step(opened, "opened")?,
    };
    let bytes = step(file.metadata(), "asked its size")?.len();
    if bytes > FILE_BYTES {
        return Err(Error::Large { bytes });
    }
    let text = step(io::read_to_string(file), "read")?;
    read(&text).map_err(|source| Error::Malformed { source })
}

/// The record's path under `state`, the person's `$XDG_STATE_HOME`, and
/// the store kept there, as the service's start reads it before it takes
/// its names on the bus: a file that cannot be read is said and the store
/// starts empty, to be replaced by the next write. It writes nothing: a
/// start on a full home serves what it kept there as on any other
/// (REQ-FILE-13), and the record is written only as a notification comes
/// or goes.
#[must_use]
pub fn started(state: &Path) -> (PathBuf, Store) {
    let path = path(state);
    let store = load(&path).unwrap_or_else(|error| {
        atomos_journal::say(
            Priority::Warning,
            &NOTIFICATIONS_RECORD_NOT_READ,
            format_args!(
                "{}; starting with no notifications",
                atomos_error::said(&error)
            ),
        );
        Store::default()
    });
    (path, store)
}

/// `store` written to `path` whole, its content replaced
/// ([`atomos_syscall_process::replacement::replace`]) and readable by its person alone --
/// what notifications said is theirs; the directory made where it is not.
///
/// # Errors
///
/// Where a step fails; the old file is then left as it was.
pub fn save(store: &Store, path: &Path) -> Result<(), Error> {
    let directory = path.parent().unwrap_or(Path::new("/"));
    step(fs::create_dir_all(directory), "given its directory")?;
    step(
        replace(
            path,
            Attributes::mode(0o600),
            Existing::Replaced,
            |mut file| file.write_all(written(store).as_bytes()),
        ),
        "put in place",
    )
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Error, FILE_BYTES, HEADER, escaped, load, path, read, save, unescaped, written};
    use crate::store::{
        ACTIONS, BODY_BYTES, KEPT, NAME_BYTES, Notification, Origin, SUMMARY_BYTES, Store, Urgency,
    };

    fn kept(id: u32, origin: Origin) -> Notification {
        Notification {
            id,
            app_name: "Mail\twith a tab".to_owned(),
            app_id: "org.example.Mail".to_owned(),
            summary: "Two\nlines".to_owned(),
            body: "a \\ backslash<b>b</b>".to_owned(),
            icon: "mail-unread".to_owned(),
            default_action: Some("default".to_owned()),
            actions: vec![("reply".to_owned(), "Reply".to_owned())],
            urgency: Urgency::Critical,
            resident: true,
            transient: false,
            time_us: 1_700_000_000_000_000,
            unread: true,
            origin,
        }
    }

    fn store() -> Store {
        Store::of(
            vec![
                kept(4, Origin::Freedesktop { sender: None }),
                Notification {
                    default_action: None,
                    actions: Vec::new(),
                    unread: false,
                    urgency: Urgency::Low,
                    resident: false,
                    ..kept(
                        7,
                        Origin::Gtk {
                            sender: None,
                            id: "alarm\r1".to_owned(),
                        },
                    )
                },
            ],
            9,
            true,
        )
    }

    #[test]
    fn a_store_written_is_read_back_the_same() {
        let text = written(&store());
        assert!(text.starts_with("atomos-notifications\ndnd\t1\nnext\t9\nn\t4\t1\t2\t1\t"));
        assert_eq!(text.lines().count(), 5);
        assert_eq!(read(&text).expect("read"), store());
        assert_eq!(
            read(&written(&Store::default())).expect("read"),
            Store::default()
        );
    }

    /// The message reading `text` fails with.
    fn refused(text: &str) -> String {
        read(text).err().map_or_default(|error| error.to_string())
    }

    #[test]
    fn a_line_not_of_the_format_is_refused_with_its_number() {
        assert_eq!(
            refused("something else\n"),
            "line 1: the first line is not \"atomos-notifications\""
        );
        // The first line exactly: a carriage return after the name is
        // another line than the format's.
        assert_eq!(
            refused("atomos-notifications\r\ndnd\t0\n"),
            "line 1: the first line is not \"atomos-notifications\""
        );
        let head = format!("{HEADER}\n");
        assert_eq!(refused(&format!("{head}dnd\t2\n")), "line 2: dnd is 0 or 1");
        assert_eq!(
            refused(&format!("{head}next\tx\n")),
            "line 2: next is a number"
        );
        assert_eq!(
            refused(&format!("{head}what\n")),
            "line 2: no line of the format"
        );
        let first = written(&store());
        let twice = first.lines().nth(3).expect("a notification's line");
        assert_eq!(
            refused(&format!("{first}{twice}\n")),
            "line 6: a number held twice"
        );
        let good = written(&store());
        let line = good.lines().nth(3).expect("a notification's line");
        for broken in [
            line.replacen("\t4\t", "\t0\t", 1),
            line.replacen("\tf\t", "\tz\t", 1),
            line.replacen("\tf\t\t", "\tf\tname\t", 1),
            line.replacen("\tf\t\t", "\tg\t\\x\t", 1),
            line.replacen("\tReply", "", 1),
            line.replacen("\tReply", "\tRe\\ply", 1),
            line.replacen("\t+default", "\tdefault", 1),
            line.replacen("\t1\t2\t", "\t7\t2\t", 1),
            line.replacen("\t1\t2\t1\t", "\t1\tz\t1\t", 1),
            line.replacen("\t1\t2\t1\t", "\t1\t2\t3\t", 1),
            line.replacen("\t1700000000000000\t", "\tnow\t", 1),
            "n\t1".to_owned(),
        ] {
            assert_eq!(
                refused(&format!("{head}{broken}\n")),
                "line 2: a notification's fields",
                "{broken}"
            );
        }
    }

    #[test]
    fn an_escape_is_one_of_four() {
        assert_eq!(escaped("a\\b\tc\rd\ne"), "a\\\\b\\tc\\rd\\ne");
        assert_eq!(
            unescaped("a\\\\b\\tc\\rd\\ne").as_deref(),
            Some("a\\b\tc\rd\ne")
        );
        assert_eq!(unescaped("\\q"), None);
        assert_eq!(unescaped("end\\"), None);
        // The line breaks beyond the record's own three, which the
        // property draws since its class is any character: kept as they
        // are, and read back so.
        let breaks = "a\u{b}b\u{c}c\u{85}d\u{2028}e\u{2029}f";
        assert_eq!(escaped(breaks), breaks);
        assert_eq!(unescaped(&escaped(breaks)).as_deref(), Some(breaks));
    }

    #[test]
    fn the_record_is_saved_whole_and_loaded_again() {
        let directory = tempfile::tempdir().expect("a directory");
        let file = path(directory.path());
        assert!(file.ends_with("atomos/notifications"));
        // None yet: an empty store.
        assert_eq!(load(&file).expect("loaded"), Store::default());
        save(&store(), &file).expect("saved");
        assert_eq!(load(&file).expect("loaded"), store());
        save(&Store::default(), &file).expect("saved again");
        assert_eq!(load(&file).expect("loaded"), Store::default());
    }

    /// Verifies: REQ-SEC-250. Technique: partition -- a record too large,
    /// a directory in its place, one not of the format, one whose directory
    /// is a file, one that cannot be replaced and one that cannot be
    /// opened. Oracle: the journal's content rule (CONTRIBUTING §12d):
    /// each is said of "the notifications' record", by its role, never by
    /// its path below the person's home.
    #[test]
    fn a_record_that_cannot_be_loaded_or_saved_is_said_by_its_role() {
        let directory = tempfile::tempdir().expect("a directory");
        let file = directory.path().join("record");
        let large = FILE_BYTES + 1;
        std::fs::write(&file, vec![b'x'; usize::try_from(large).expect("a size")])
            .expect("written");
        assert_eq!(
            load(&file).err().map(|error| error.to_string()),
            Some(format!(
                "the notifications' record holds {large} bytes, more than the {FILE_BYTES} it may"
            ))
        );
        // A directory where the file is: it opens, and is not read.
        let folder = directory.path().join("folder");
        std::fs::create_dir(&folder).expect("a folder");
        assert_eq!(
            load(&folder).err().map(|error| error.to_string()),
            Some("the notifications' record could not be read".to_owned())
        );
        std::fs::write(&file, "junk\n").expect("written");
        assert_eq!(
            load(&file).err().map(|error| atomos_error::said(&error)),
            Some(format!(
                "the notifications' record is not of its format: line 1: the first line is not \
                 \"{HEADER}\""
            ))
        );
        // Its directory a file.
        let beneath = file.join("notifications");
        assert_eq!(
            save(&Store::default(), &beneath)
                .err()
                .map(|error| error.to_string()),
            Some("the notifications' record could not be given its directory".to_owned())
        );
        // The file itself a directory with something in it: not replaced.
        std::fs::write(folder.join("inside"), "").expect("written");
        assert_eq!(
            save(&Store::default(), &folder)
                .err()
                .map(|error| error.to_string()),
            Some("the notifications' record could not be put in place".to_owned())
        );
        // A file that cannot be opened: a name too long.
        let long = directory.path().join("n".repeat(300));
        assert!(matches!(
            load(&long),
            Err(Error::Io {
                action: "opened",
                ..
            })
        ));
        assert_eq!(
            load(&long).err().map(|error| error.to_string()),
            Some("the notifications' record could not be opened".to_owned())
        );
    }

    #[test]
    fn a_transient_notification_is_not_written() {
        let transient = Notification {
            transient: true,
            ..kept(
                3,
                Origin::Freedesktop {
                    sender: Some(":1.9".to_owned()),
                },
            )
        };
        let mut held = store().notifications().to_vec();
        held.push(transient);
        let text = written(&Store::of(held, 9, true));
        assert_eq!(text, written(&store()));
        assert_eq!(read(&text).expect("read"), store());
    }

    #[test]
    fn who_sent_a_notification_is_not_written() {
        let mut sent = store().notifications().to_vec();
        sent[0].origin = Origin::Freedesktop {
            sender: Some(":1.9".to_owned()),
        };
        sent[1].origin = Origin::Gtk {
            sender: Some(":1.10".to_owned()),
            id: "alarm\r1".to_owned(),
        };
        let text = written(&Store::of(sent, 9, true));
        assert!(!text.contains(":1."), "{text}");
        // Read back, each belongs to no sender.
        assert_eq!(read(&text).expect("read"), store());
    }

    #[test]
    fn a_full_store_of_the_longest_fields_fits_a_record() {
        // Every field at its bound, each byte a backslash, which the file
        // writes as two; each of its own application, so that all are kept.
        let wide = "\\".repeat(NAME_BYTES);
        let notifications: Vec<Notification> = (1..=u32::try_from(KEPT).expect("a count"))
            .map(|id| Notification {
                id,
                app_name: wide.clone(),
                app_id: format!("{id}{wide}"),
                summary: "\\".repeat(SUMMARY_BYTES),
                body: "\\".repeat(BODY_BYTES),
                icon: wide.clone(),
                default_action: Some(wide.clone()),
                actions: vec![(wide.clone(), wide.clone()); ACTIONS],
                time_us: i64::MIN,
                origin: Origin::Gtk {
                    sender: None,
                    id: wide.clone(),
                },
                ..kept(0, Origin::Freedesktop { sender: None })
            })
            .collect();
        let full = Store::of(notifications, u32::MAX, true);
        assert_eq!(full.notifications().len(), KEPT);
        let text = written(&full);
        assert!(
            u64::try_from(text.len()).expect("a size") <= FILE_BYTES,
            "{} bytes",
            text.len()
        );
        assert_eq!(read(&text).expect("read"), full);
    }

    /// One step of a store's life: a notification added -- of which
    /// application, from which sender, through which interface, with what
    /// body and summary, and whether it is transient or resident, of which
    /// urgency, with how many actions, in place of which number -- or the
    /// list read.
    type Step = (
        u8,
        u8,
        bool,
        String,
        String,
        bool,
        bool,
        u8,
        usize,
        u32,
        bool,
    );

    fn step() -> impl Strategy<Value = Step> {
        (
            0_u8..4,
            0_u8..3,
            any::<bool>(),
            r"(<[/]?[biua]>|&[#a-z0-9]{0,4};?|[<>&\\\t\n\r]|[a-z\x{e9} ]{0,3}){0,800}",
            r"[a-z\\\t\n\r\x{e9}]{0,40}",
            any::<bool>(),
            any::<bool>(),
            0_u8..4,
            0_usize..5,
            0_u32..8,
            any::<bool>(),
        )
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn a_store_begins_with_its_name_alone_and_no_other_first_line_reads(
            first in prop_oneof![Just("atomos-notifications".to_owned()), "[ -~\r]{0,30}"],
        ) {
            // Q-535: the first line names the format, with no number of a
            // form, and the reader takes that line alone.
            let text = written(&store());
            let (head, rest) = text.split_once('\n').expect("a first line");
            prop_assert_eq!(head, "atomos-notifications");
            let read = read(&format!("{first}\n{rest}"));
            if first == HEADER {
                prop_assert_eq!(read.expect("read"), store());
            } else {
                prop_assert_eq!(
                    read.err().map(|error| error.to_string()),
                    Some("line 1: the first line is not \"atomos-notifications\"".to_owned())
                );
            }
        }

        // Any text, line breaks among it, which `.` alone never draws.
        #[test]
        fn any_text_survives_its_escape(text in "(?s).{0,40}") {
            prop_assert_eq!(unescaped(&escaped(&text)), Some(text.clone()));
            prop_assert!(!escaped(&text).contains(['\t', '\n', '\r']));
        }

        #[test]
        fn a_store_written_and_read_back_is_unchanged(
            steps in proptest::collection::vec(step(), 0..16),
            do_not_disturb in any::<bool>(),
        ) {
            let mut store = Store::default();
            let _ = store.set_do_not_disturb(do_not_disturb);
            for (app, sender, gtk, body, summary, transient, resident, urgency, actions, replaces, read_all) in steps {
                let sender = format!(":1.{sender}");
                let origin = if gtk {
                    Origin::Gtk { sender: Some(sender), id: format!("n\t{app}") }
                } else {
                    Origin::Freedesktop { sender: Some(sender) }
                };
                let notification = Notification {
                    app_id: format!("org.example.App{app}"),
                    summary,
                    body,
                    default_action: (actions % 2 == 0).then(|| "default".to_owned()),
                    actions: (0..actions).map(|index| (format!("a{index}"), format!("A\\{index}"))).collect(),
                    urgency: Urgency::of(urgency),
                    resident,
                    transient,
                    ..kept(0, origin)
                };
                let _ = store.add(notification, replaces, i64::from(replaces) - 4);
                if read_all {
                    let _ = store.mark_read();
                }
            }
            // Neither a transient one nor a sender is written.
            let kept: Vec<Notification> = store
                .notifications()
                .iter()
                .filter(|kept| !kept.transient)
                .map(|kept| Notification {
                    origin: match &kept.origin {
                        Origin::Freedesktop { .. } => Origin::Freedesktop { sender: None },
                        Origin::Gtk { id, .. } => Origin::Gtk { sender: None, id: id.clone() },
                    },
                    ..kept.clone()
                })
                .collect();
            let back = read(&written(&store)).expect("read");
            prop_assert_eq!(back.notifications(), kept.as_slice());
            prop_assert_eq!(back.next(), store.next());
            prop_assert_eq!(back.do_not_disturb(), store.do_not_disturb());
            // Written again, it is the same text.
            prop_assert_eq!(written(&back), written(&store));
        }
    }
}

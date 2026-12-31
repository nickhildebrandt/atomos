// SPDX-License-Identifier: GPL-3.0-or-later

//! The dock's ear on the session bus: every
//! `com.canonical.Unity.LauncherEntry.Update` signal, its `(s a{sv})` read
//! into the engine's values and merged by the state as that sender's
//! (rules R14.1: GDBus on the main loop); and each sender that holds an
//! entry, is being told or was told, followed by GDBus's own follower of a
//! name (`g_bus_watch_name_on_connection`, [`Listening::follow`]), by which
//! a unique name that leaves the bus takes its entries off the dock, and
//! the updates that wait for it to be told along -- GDBus
//! takes that word from the bus alone, and asks for it before it asks
//! whether the name is there still, so that a sender gone before it is
//! followed is gone all the same. What an app sends is untrusted: the
//! engine bounds and checks it, and a refused update is said to the
//! journal and dropped.
//!
//! **An update sets its sender's app's entry alone** (the owner, Q-629 b;
//! rulebook R22.35). At a sender's first update the bus is asked who it is
//! ([`atomos_desktop_kit::credentials`]): the user its process runs as and
//! a pidfd of that process, by which `atomos-peer` admits it -- any process
//! of the shell's person, another user's none ([`SENDERS`], the person's-user
//! bound) -- and reads the unit the
//! process runs in of the person's own service manager, the process still
//! there once read; that unit names the app by systemd's convention
//! ([`atomos_peer::unit::app_of`], by the one reader of an app's name,
//! decisions 0227 and 0274). The engine merges what the sender sends for that app's
//! entry, and nothing for any other's, nor anything of a sender that runs
//! as no app's own unit ([`judged`]).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use atomos_dbus::connection::Credentials;
use atomos_desktop_kit::credentials;
use atomos_journal::message::shell::{
    SHELL_LAUNCHER_SENDER_KNOWN, SHELL_LAUNCHER_SENDER_UNTOLD, SHELL_LAUNCHER_UPDATE_REFUSED,
};
use atomos_journal::{Journal, Priority};
use atomos_peer::Refusal;
use atomos_shell_model::launcher::{Heard, Identity, Refused, Value};

use crate::state::State;

/// The interface the signal is of.
pub const INTERFACE: &str = "com.canonical.Unity.LauncherEntry";

/// The signal.
pub const SIGNAL: &str = "Update";

/// The most properties one update's dictionary is read for: the API has
/// five, and a launcher's extension a few more.
pub const PROPERTIES: usize = 32;

/// The dock's listening on one connection: the updates' subscription and a
/// follower of each sender that holds an entry, is being told or was told
/// ([`atomos_shell_model::launcher::Launchers::senders`]) -- at most
/// [`ENTRIES`] + [`TOLD`] + [`ASKING`], one match rule of the bus's each
/// --; dropped, the listening ends.
///
/// [`ENTRIES`]: atomos_shell_model::launcher::ENTRIES
/// [`TOLD`]: atomos_shell_model::launcher::TOLD
/// [`ASKING`]: atomos_shell_model::launcher::ASKING
#[derive(Debug)]
pub struct Listening {
    /// The connection listened on.
    connection: gio::DBusConnection,
    /// The launcher entries' updates.
    _updates: gio::SignalSubscription,
    /// GDBus's follower of each sender followed, by its unique name.
    followed: BTreeMap<String, gio::WatcherId>,
}

impl Listening {
    /// Follows each of `senders` -- those that hold an entry, are being
    /// told or were told -- not followed yet, its leaving the bus dropping
    /// its entries and what waits for it from `state`, and no longer
    /// follows a sender not among them.
    pub fn follow(&mut self, senders: &BTreeSet<String>, state: &State) {
        let (kept, done) = std::mem::take(&mut self.followed)
            .into_iter()
            .partition(|(sender, _)| senders.contains(sender));
        self.followed = kept;
        for (_, watch) in done {
            gio::bus_unwatch_name(watch);
        }
        for sender in senders {
            if self.followed.contains_key(sender) {
                continue;
            }
            let watch = gio::bus_watch_name_on_connection(
                &self.connection,
                sender,
                gio::BusNameWatcherFlags::NONE,
                |_, _, _| {},
                glib::clone!(
                    #[weak]
                    state,
                    move |_, sender| state.launcher_vanished(sender)
                ),
            );
            self.followed.insert(sender.clone(), watch);
        }
    }

    /// The unique names followed: the senders that hold an entry, are
    /// being told or were told.
    #[must_use]
    pub fn followed(&self) -> Vec<&str> {
        self.followed.keys().map(String::as_str).collect()
    }
}

impl Drop for Listening {
    fn drop(&mut self) {
        for (_, watch) in std::mem::take(&mut self.followed) {
            gio::bus_unwatch_name(watch);
        }
    }
}

/// Listens on `connection` for updates, which go to `state` as their
/// sender's; their senders are followed as the state holds their entries
/// or what it was told of them ([`Listening::follow`]). Who a sender is is
/// asked on `connection` too.
#[must_use]
pub fn listen(connection: &gio::DBusConnection, state: &State) -> Listening {
    let updates = connection.subscribe_to_signal(
        None,
        Some(INTERFACE),
        Some(SIGNAL),
        None,
        None,
        gio::DBusSignalFlags::NONE,
        glib::clone!(
            #[weak]
            state,
            #[strong]
            connection,
            move |signal| {
                heard(
                    &state,
                    &connection,
                    signal.sender_name,
                    signal.parameters,
                    &mut atomos_journal::Process,
                );
            }
        ),
    );
    Listening {
        connection: connection.clone(),
        _updates: updates,
        followed: BTreeMap::new(),
    }
}

/// One update's parameters, which the bus name `sender` sent, merged into
/// `state`, or said to `journal` and dropped; at a sender's first, who it
/// is is asked on `connection`, and its updates wait for the answer, which
/// is said to the process's journal.
pub fn heard(
    state: &State,
    connection: &gio::DBusConnection,
    sender: &str,
    parameters: &glib::Variant,
    journal: &mut dyn Journal,
) {
    let Some((uri, properties)) = read(parameters) else {
        journal.say(
            Priority::Notice,
            &SHELL_LAUNCHER_UPDATE_REFUSED,
            format_args!(
                "a launcher entry's update from {sender} was not (s a{{sv}}), and was dropped"
            ),
        );
        return;
    };
    let named: Vec<(&str, Value)> = properties
        .iter()
        .map(|(key, value)| (key.as_str(), *value))
        .collect();
    match state.launcher_heard(sender, &uri, &named) {
        Heard::Ask => {
            let sender = sender.to_owned();
            glib::spawn_future_local(glib::clone!(
                #[weak]
                state,
                #[strong]
                connection,
                async move {
                    let journal = &mut atomos_journal::Process;
                    let identity =
                        identified(&connection, &sender, &state.processes(), journal).await;
                    for merged in state.launcher_told(&sender, identity) {
                        said(journal, &sender, merged);
                    }
                }
            ));
        }
        Heard::Waiting => {}
        Heard::Merged(merged) => said(journal, sender, merged),
    }
}

/// An update's refusal, of `sender`'s, said to `journal`.
fn said(journal: &mut dyn Journal, sender: &str, merged: Result<String, Refused>) {
    if let Err(refused) = merged {
        journal.say(
            Priority::Notice,
            &SHELL_LAUNCHER_UPDATE_REFUSED,
            format_args!(
                "a launcher entry's update from {sender} was refused: {}",
                atomos_desktop_kit::journal::said(&refused)
            ),
        );
    }
}

/// Who may set a launcher entry, of the person the shell serves: any
/// process of theirs ([`atomos_peer::PersonService`], the person's-user
/// bound), told then as an app or none.
pub const SENDERS: [atomos_peer::Rule<'static>; 1] = [atomos_peer::Rule::AnyUser];

/// Who the bus name `sender` is, as the bus on `connection` says and the
/// process files under `processes` tell ([`judged`]), asked within GDBus's
/// default wait, as the shell's other questions to the bus; said to
/// `journal`.
async fn identified(
    connection: &gio::DBusConnection,
    sender: &str,
    processes: &Path,
    journal: &mut dyn Journal,
) -> Identity {
    judged(
        sender,
        credentials::of(connection, sender, -1).await,
        atomos_syscall::process::getuid().as_raw(),
        processes,
        journal,
    )
}

/// Who `sender` is, as the bus `told` it, a process of the person `uid`,
/// its files under `processes`: the app whose own unit it runs in -- said
/// to `journal`, as what a machine's dock is read by; no app for another
/// user's process, one of no app's unit or one where apps run as no app;
/// untold -- and said -- where the bus did not say, its unit could not be
/// read or it ended.
#[must_use]
pub fn judged(
    sender: &str,
    told: Result<Credentials, credentials::Error>,
    uid: u32,
    processes: &Path,
    journal: &mut dyn Journal,
) -> Identity {
    let told = match told {
        Ok(told) => told,
        Err(error) => {
            journal.say(
                Priority::Notice,
                &SHELL_LAUNCHER_SENDER_UNTOLD,
                format_args!(
                    "who sent a launcher entry's update ({sender}) could not be told: {}",
                    atomos_desktop_kit::journal::said(&error)
                ),
            );
            return Identity::Untold;
        }
    };
    // Another user's process is no app of the person's: admitted first by
    // the person's-user bound, a rule of the user alone that reads no file.
    if atomos_peer::PersonService::new(uid, &SENDERS)
        .admitted_pidfd(&told.process, told.uid, &atomos_peer::Roots::machine())
        .is_err()
    {
        return Identity::NoApp;
    }
    match atomos_peer::unit::app_of(&told.process, uid, processes) {
        Ok(Some(app)) => {
            journal.say(
                Priority::Info,
                &SHELL_LAUNCHER_SENDER_KNOWN,
                format_args!("a launcher entry's sender {sender} runs as the app {app}"),
            );
            Identity::App(app.to_string())
        }
        Ok(None) | Err(Refusal::NoApp(_)) => Identity::NoApp,
        Err(refusal) => {
            journal.say(
                Priority::Notice,
                &SHELL_LAUNCHER_SENDER_UNTOLD,
                format_args!(
                    "where a launcher entry's sender {sender} runs could not be read: {}",
                    atomos_desktop_kit::journal::said(&refusal)
                ),
            );
            Identity::Untold
        }
    }
}

/// The URI and the properties of `(s a{sv})`, the first [`PROPERTIES`] of
/// them; none for another type.
#[must_use]
pub fn read(parameters: &glib::Variant) -> Option<(String, Vec<(String, Value)>)> {
    if parameters.type_() != glib::VariantTy::new("(sa{sv})").ok()? {
        return None;
    }
    let uri: String = parameters.child_value(0).get()?;
    let dictionary = parameters.child_value(1);
    let properties = dictionary
        .iter()
        .take(PROPERTIES)
        .filter_map(|entry| {
            let key: String = entry.child_value(0).get()?;
            let boxed = entry.child_value(1);
            let inner = boxed.as_variant()?;
            Some((key, value(&inner)))
        })
        .collect();
    Some((uri, properties))
}

/// A property's value by its type.
fn value(variant: &glib::Variant) -> Value {
    if let Some(double) = variant.get::<f64>() {
        Value::Double(double)
    } else if let Some(boolean) = variant.get::<bool>() {
        Value::Boolean(boolean)
    } else if let Some(integer) = variant.get::<i64>() {
        Value::Integer(integer)
    } else {
        Value::Other
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use atomos_dbus::connection::Credentials;
    use atomos_desktop_kit::credentials;
    use atomos_journal::message::shell::{
        SHELL_LAUNCHER_SENDER_KNOWN, SHELL_LAUNCHER_SENDER_UNTOLD,
    };
    use atomos_journal::{Priority, Recording};
    use atomos_shell_model::launcher::{Identity, Value};
    use glib::prelude::*;

    use super::{PROPERTIES, judged, read, value};

    /// The person's user.
    fn uid() -> u32 {
        atomos_syscall::process::getuid().as_raw()
    }

    /// What the bus says of this process: its user and a pidfd of it.
    fn this_process() -> Credentials {
        let pid = atomos_syscall::process::getpid().expect("ours");
        let process =
            atomos_syscall::process::pidfd_open(pid, atomos_syscall::process::PidfdFlags::empty())
                .expect("a pidfd");
        Credentials {
            uid: uid(),
            process,
        }
    }

    /// Process files under `directory` that say this process runs in
    /// `group` of the person's own manager.
    fn running_in(directory: &Path, group: &str) -> PathBuf {
        let processes = directory.join(group.replace('/', "_"));
        let process = processes.join(std::process::id().to_string());
        std::fs::create_dir_all(&process).expect("made");
        let uid = uid();
        std::fs::write(
            process.join("cgroup"),
            format!("0::/user.slice/user-{uid}.slice/user@{uid}.service/{group}\n"),
        )
        .expect("written");
        processes
    }

    /// Verifies: REQ-PERM-97, R22.35, REQ-PERM-290. Technique: partition -- an app's own unit
    /// and an instance of it, a unit of the session's, a unit where apps run
    /// that is no app's, another user, a bus that did not say, files that do
    /// not read. Oracle: specification -- the owner's Q-629 b and decision
    /// 0227: the app is the sender's unit's, which is said; anything else
    /// sets no entry, and what could not be told is said and asked again.
    #[test]
    fn a_sender_is_the_app_its_unit_names_and_nothing_else_is_an_app() {
        let directory = tempfile::tempdir().expect("a directory");
        let at = |group: &str| running_in(directory.path(), group);
        let mut journal = Recording::default();
        for (group, expected) in [
            (
                "app.slice/app-org.gnome.Maps.service",
                Identity::App("org.gnome.Maps".to_owned()),
            ),
            (
                "app.slice/app-org.gnome.Maps@2.service",
                Identity::App("org.gnome.Maps".to_owned()),
            ),
            ("session.slice/atomos-shell.service", Identity::NoApp),
            ("app.slice/run-u7.scope", Identity::NoApp),
        ] {
            assert_eq!(
                judged(":1.7", Ok(this_process()), uid(), &at(group), &mut journal),
                expected,
                "{group}"
            );
        }
        // Each app said, and nothing of no app's.
        assert_eq!(journal.said(), [SHELL_LAUNCHER_SENDER_KNOWN.name; 2]);
        assert!(
            journal
                .entries
                .iter()
                .all(|entry| entry.priority == Priority::Info
                    && entry.text.contains(":1.7")
                    && entry.text.contains("org.gnome.Maps")),
            "{journal:?}"
        );
        let mut journal = Recording::default();
        let maps = at("app.slice/app-org.gnome.Maps.service");
        assert_eq!(
            judged(
                ":1.7",
                Ok(this_process()),
                uid().wrapping_add(1),
                &maps,
                &mut journal
            ),
            Identity::NoApp
        );
        // A process the bus names another user's -- another person's, or
        // root's --, in the app's unit of the shell's own person: no app of
        // the person's, refused by the person's-user bound before its unit
        // is read.
        for other in [uid().wrapping_add(1), 0] {
            let told = Credentials {
                uid: other,
                ..this_process()
            };
            assert_eq!(
                judged(":1.7", Ok(told), uid(), &maps, &mut journal),
                Identity::NoApp,
                "{other}"
            );
        }
        let untold = credentials::Error::NoProcessFd {
            sender: ":1.7".to_owned(),
        };
        assert_eq!(
            judged(":1.7", Err(untold), uid(), &maps, &mut journal),
            Identity::Untold
        );
        assert_eq!(
            judged(
                ":1.7",
                Ok(this_process()),
                uid(),
                &directory.path().join("none"),
                &mut journal
            ),
            Identity::Untold
        );
        // Untold, each with its sender, at a notice; another user's is no
        // app, and not said.
        assert_eq!(journal.said(), [SHELL_LAUNCHER_SENDER_UNTOLD.name; 2]);
        assert!(
            journal
                .entries
                .iter()
                .all(|entry| entry.priority == Priority::Notice && entry.text.contains(":1.7")),
            "{journal:?}"
        );
    }

    fn update(properties: &[(&str, glib::Variant)]) -> glib::Variant {
        let dictionary = glib::VariantDict::new(None);
        for (key, value) in properties {
            dictionary.insert_value(key, value);
        }
        glib::Variant::tuple_from_iter(["application://a.desktop".to_variant(), dictionary.end()])
    }

    #[test]
    fn an_update_is_read_by_its_types() {
        let read = read(&update(&[
            ("progress", 0.5_f64.to_variant()),
            ("count", 3_i64.to_variant()),
            ("urgent", true.to_variant()),
            ("quicklist", "/menu".to_variant()),
        ]));
        let Some((uri, mut properties)) = read else {
            panic!("an update was not read");
        };
        properties.sort_by(|one, other| one.0.cmp(&other.0));
        assert_eq!(uri, "application://a.desktop");
        assert_eq!(
            properties,
            vec![
                ("count".to_owned(), Value::Integer(3)),
                ("progress".to_owned(), Value::Double(0.5)),
                ("quicklist".to_owned(), Value::Other),
                ("urgent".to_owned(), Value::Boolean(true)),
            ]
        );
        assert_eq!(value(&1_u8.to_variant()), Value::Other);
    }

    #[test]
    fn another_type_is_not_read_and_the_properties_are_bounded() {
        assert_eq!(read(&"a".to_variant()), None);
        let many: Vec<(String, glib::Variant)> = (0..PROPERTIES + 5)
            .map(|index| (format!("key{index}"), true.to_variant()))
            .collect();
        let named: Vec<(&str, glib::Variant)> = many
            .iter()
            .map(|(key, value)| (key.as_str(), value.clone()))
            .collect();
        let Some((_, properties)) = read(&update(&named)) else {
            panic!("an update was not read");
        };
        assert_eq!(properties.len(), PROPERTIES);
    }
}

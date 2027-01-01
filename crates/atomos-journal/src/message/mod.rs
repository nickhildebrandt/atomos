// SPDX-License-Identifier: Apache-2.0

//! The journal's messages atomos says (decision 0256): every entry that
//! matters to whoever reads the journal after the fact -- a person at the
//! machine, an administrator, `atomos doctor`, a test -- is an instance of an
//! entry of the one catalogue, an [`atomos_catalogue::Entry`] with its
//! `MESSAGE_ID` ([`atomos_catalogue::journal::MessageId`]), its title, what
//! it means and what to do ([`atomos_catalogue::journal::Logged`]).
//!
//! The messages are declared once, here, a module for each program that
//! says them, and said three ways: as systemd's message catalogue
//! ([`catalogue`], by the catalogue's one writer,
//! [`atomos_catalogue::journal::catalogue`]; `journalctl(1)`, `--catalog`;
//! systemd's "Journal Message Catalogs"), which every image carries under
//! `/usr/lib/systemd/catalog/`, so that `journalctl -x` explains an entry of
//! atomos's as it explains one of systemd's; as the documentation's page of
//! the messages ([`page`]), in the form of a finding's page, which `cargo
//! xtask build golden --package atomos-config --test pages` writes to
//! [`PAGE`] beside the findings' own pages; and as the identities a
//! test or a reader matches an entry by, never by its prose, which may be
//! reworded (M0.112).
//!
//! A message and a finding are one type and one name space (decision 0256
//! §2, amended 2026-12-29): a message that is no finding is an entry of the
//! information kind, one the machine met an operational finding, and where a
//! running machine sees the state a build finds, the message names the
//! finding ([`Logged::finding`]) instead of explaining it again. A check of
//! a running machine its program says is listed among the program's
//! messages as it is ([`Program::messages`]), its text its check's.
//!
//! [`Logged::finding`]: atomos_catalogue::journal::Logged::finding

use std::fmt::Write as _;

use atomos_catalogue::{Entry, Kind};

use crate::entry::FieldName;

pub mod access;
pub mod archive_manager;
pub mod authority;
pub mod backup;
pub mod build;
pub mod bus;
pub mod calculator;
pub mod camera;
pub mod clipboard_history;
pub mod clocks;
pub mod clocks_alarms;
pub mod compositor;
pub mod confinement;
pub mod connection_table;
pub mod console;
pub mod console_host;
pub mod database;
mod declaration;
pub mod desktop;
pub mod device_signer;
pub mod document_scanner;
pub mod document_store;
pub mod exchange_rates;
pub mod files;
pub mod firewall;
pub mod forecasts;
pub mod greeter;
pub mod gstreamer;
pub mod hardware_harness;
pub mod hotplug;
pub mod ingress;
pub mod init;
pub mod instance_listener;
pub mod intrusion_detection;
pub mod journal;
pub mod keyring;
pub mod lease_names;
pub mod location;
pub mod login;
pub mod microphones;
pub mod network_manager;
pub mod node;
pub mod node_health;
pub mod notifications;
pub mod operations;
pub mod picture;
pub mod polkit_agent;
pub mod pools;
pub mod portal;
pub mod preferences;
pub mod printd;
pub mod realtime;
pub mod reflect;
pub mod resident;
pub mod resolver_tls;
pub mod revocation;
pub mod search;
pub mod search_feed;
pub mod secret_service;
pub mod session_manager;
pub mod settingsd;
pub mod shell;
pub mod sound_recorder;
pub mod system_monitor;
pub mod system_settings;
pub mod test_daemon;
pub mod test_kit;
pub mod test_setup;
pub mod text_editor;
pub mod time;
pub mod unbound_reload;
pub mod update;
pub mod user_database;
pub mod weather;

/// The field naming a device on a network a machine is on by its IP
/// address: the neighbour that proves a leak of the network's isolation,
/// a router or DHCP server that is not the machine, or the partner a
/// client chose. One name for every program that says one.
pub const PEER_ADDRESS: FieldName = FieldName::new("ATOMOS_PEER_ADDRESS");

/// The field naming such a device by its hardware address.
pub const PEER_HARDWARE_ADDRESS: FieldName = FieldName::new("ATOMOS_PEER_HARDWARE_ADDRESS");

/// The field naming the network of the machine's configuration an entry
/// is of, by its name there. One name for every program that says one.
pub const NETWORK: FieldName = FieldName::new("ATOMOS_NETWORK");

/// The messages one program says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Program {
    /// The program, as its unit runs it -- or as a person runs it, `atomos`
    /// the command line, whose build side says its messages to the display
    /// and a test's capture (decision 0023 as amended 2026-12-28) --; the
    /// programs, where a library that only they link says the message; or
    /// what says it where every program, every test or every app of the
    /// desktop does.
    pub name: &'static str,
    /// Its messages: the entries it says in the journal, each with its
    /// `MESSAGE_ID`.
    pub messages: &'static [&'static Entry],
    /// Where it says them: on a machine, whose image carries their
    /// explanations ([`catalogue`]), or on the build host alone.
    pub said_on: SaidOn,
}

/// Where a program says its messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SaidOn {
    /// On a machine: a program an image runs.
    Machine,
    /// On the build host alone -- the command line's build and the test
    /// kit, to a person's display or a test's capture --, never on a
    /// machine: no image carries its messages.
    BuildHost,
}

/// Every program's messages, in the order of their names.
pub static PROGRAMS: &[Program] = &[
    Program {
        name: "atomos",
        messages: build::MESSAGES,
        said_on: SaidOn::BuildHost,
    },
    Program {
        name: "atomos-archive-manager",
        messages: archive_manager::MESSAGES,
        said_on: SaidOn::Machine,
    },
    Program {
        name: "atomos-authority",
        messages: authority::MESSAGES,
        said_on: SaidOn::Machine,
    },
    Program {
        name: "atomos-backup",
        messages: backup::MESSAGES,
        said_on: SaidOn::Machine,
    },
    Program {
        name: "atomos-bus-launch",
        messages: bus::MESSAGES,
        said_on: SaidOn::Machine,
    },
    Program {
        name: "atomos-calculator",
        messages: calculator::MESSAGES,
        said_on: SaidOn::Machine,
    },
    Program {
        name: "atomos-camera",
        messages: camera::MESSAGES,
        said_on: SaidOn::Machine,
    },
    Program {
        name: "atomos-clipboard-history",
        messages: clipboard_history::MESSAGES,
        said_on: SaidOn::Machine,
    },
    Program {
        name: "atomos-clocks",
        messages: clocks::MESSAGES,
        said_on: SaidOn::Machine,
    },
    Program {
        name: "atomos-clocks-alarms",
        messages: clocks_alarms::MESSAGES,
        said_on: SaidOn::Machine,
    },
    Program {
        name: "atomos-compositor",
        messages: compositor::MESSAGES,
        said_on: SaidOn::Machine,
    },
    Program {
        name: "atomos-confinement",
        messages: confinement::MESSAGES,
        said_on: SaidOn::Machine,
    },
    Program {
        name: "atomos-connection-table",
        messages: connection_table::MESSAGES,
        said_on: SaidOn::Machine,
    },
    Program {
        name: "atomos-console",
        messages: console::MESSAGES,
        said_on: SaidOn::Machine,
    },
    Program {
        name: "atomos-console-host",
        messages: console_host::MESSAGES,
        said_on: SaidOn::Machine,
    },
    Program {
        name: "atomos-device-signer",
        messages: device_signer::MESSAGES,
        said_on: SaidOn::Machine,
    },
    Program {
        name: "atomos-document-scanner",
        messages: document_scanner::MESSAGES,
        said_on: SaidOn::Machine,
    },
    Program {
        name: "atomos-document-store",
        messages: document_store::MESSAGES,
        said_on: SaidOn::Machine,
    },
    Program {
        name: "atomos-exchange-rates",
        messages: exchange_rates::MESSAGES,
        said_on: SaidOn::Machine,
    },
    Program {
        name: "atomos-files",
        messages: files::MESSAGES,
        said_on: SaidOn::Machine,
    },
    Program {
        name: "atomos-firewall",
        messages: firewall::MESSAGES,
        said_on: SaidOn::Machine,
    },
    Program {
        name: "atomos-forecasts",
        messages: forecasts::MESSAGES,
        said_on: SaidOn::Machine,
    },
    Program {
        name: "atomos-greeter",
        messages: greeter::MESSAGES,
        said_on: SaidOn::Machine,
    },
    Program {
        name: "atomos-hardware-harness",
        messages: hardware_harness::MESSAGES,
        said_on: SaidOn::Machine,
    },
    Program {
        name: "atomos-hotplug",
        messages: hotplug::MESSAGES,
        said_on: SaidOn::Machine,
    },
    Program {
        name: "atomos-ingress",
        messages: ingress::MESSAGES,
        said_on: SaidOn::Machine,
    },
    Program {
        name: "atomos-init",
        messages: init::MESSAGES,
        said_on: SaidOn::Machine,
    },
    Program {
        name: "atomos-instance-listener",
        messages: instance_listener::MESSAGES,
        said_on: SaidOn::Machine,
    },
    Program {
        name: "atomos-intrusion-detection",
        messages: intrusion_detection::MESSAGES,
        said_on: SaidOn::Machine,
    },
    Program {
        name: "atomos-keyring",
        messages: keyring::MESSAGES,
        said_on: SaidOn::Machine,
    },
    Program {
        name: "atomos-lease-names",
        messages: lease_names::MESSAGES,
        said_on: SaidOn::Machine,
    },
    Program {
        name: "atomos-location",
        messages: location::MESSAGES,
        said_on: SaidOn::Machine,
    },
    Program {
        name: "atomos-login",
        messages: login::MESSAGES,
        said_on: SaidOn::Machine,
    },
    Program {
        name: "atomos-network-manager",
        messages: network_manager::MESSAGES,
        said_on: SaidOn::Machine,
    },
    Program {
        name: "atomos-node",
        messages: node::MESSAGES,
        said_on: SaidOn::Machine,
    },
    Program {
        name: "atomos-node-health",
        messages: node_health::MESSAGES,
        said_on: SaidOn::Machine,
    },
    Program {
        name: "atomos-notifications",
        messages: notifications::MESSAGES,
        said_on: SaidOn::Machine,
    },
    Program {
        name: "atomos-operations",
        messages: operations::MESSAGES,
        said_on: SaidOn::Machine,
    },
    Program {
        name: "atomos-picture",
        messages: picture::MESSAGES,
        said_on: SaidOn::Machine,
    },
    Program {
        name: "atomos-polkit-agent",
        messages: polkit_agent::MESSAGES,
        said_on: SaidOn::Machine,
    },
    Program {
        name: "atomos-pools",
        messages: pools::MESSAGES,
        said_on: SaidOn::Machine,
    },
    Program {
        name: "atomos-portal",
        messages: portal::MESSAGES,
        said_on: SaidOn::Machine,
    },
    Program {
        name: "atomos-preferences",
        messages: preferences::MESSAGES,
        said_on: SaidOn::Machine,
    },
    Program {
        name: "atomos-printd",
        messages: printd::MESSAGES,
        said_on: SaidOn::Machine,
    },
    Program {
        name: "atomos-realtime",
        messages: realtime::MESSAGES,
        said_on: SaidOn::Machine,
    },
    Program {
        name: "atomos-reflect",
        messages: reflect::MESSAGES,
        said_on: SaidOn::Machine,
    },
    Program {
        name: "atomos-resident",
        messages: resident::MESSAGES,
        said_on: SaidOn::Machine,
    },
    Program {
        name: "atomos-resolver-tls",
        messages: resolver_tls::MESSAGES,
        said_on: SaidOn::Machine,
    },
    Program {
        name: "atomos-search",
        messages: search::MESSAGES,
        said_on: SaidOn::Machine,
    },
    Program {
        name: "atomos-search-feed",
        messages: search_feed::MESSAGES,
        said_on: SaidOn::Machine,
    },
    Program {
        name: "atomos-secret-service",
        messages: secret_service::MESSAGES,
        said_on: SaidOn::Machine,
    },
    Program {
        name: "atomos-session-manager",
        messages: session_manager::MESSAGES,
        said_on: SaidOn::Machine,
    },
    Program {
        name: "atomos-settingsd",
        messages: settingsd::MESSAGES,
        said_on: SaidOn::Machine,
    },
    Program {
        name: "atomos-shell",
        messages: shell::MESSAGES,
        said_on: SaidOn::Machine,
    },
    Program {
        name: "atomos-sound-recorder",
        messages: sound_recorder::MESSAGES,
        said_on: SaidOn::Machine,
    },
    Program {
        name: "atomos-system-monitor",
        messages: system_monitor::MESSAGES,
        said_on: SaidOn::Machine,
    },
    Program {
        name: "atomos-system-settings",
        messages: system_settings::MESSAGES,
        said_on: SaidOn::Machine,
    },
    Program {
        name: "atomos-test-setup",
        messages: test_setup::MESSAGES,
        said_on: SaidOn::Machine,
    },
    Program {
        name: "atomos-testd",
        messages: test_daemon::MESSAGES,
        said_on: SaidOn::Machine,
    },
    Program {
        name: "atomos-text-editor",
        messages: text_editor::MESSAGES,
        said_on: SaidOn::Machine,
    },
    Program {
        name: "atomos-time",
        messages: time::MESSAGES,
        said_on: SaidOn::Machine,
    },
    Program {
        name: "atomos-unbound-reload",
        messages: unbound_reload::MESSAGES,
        said_on: SaidOn::Machine,
    },
    Program {
        name: "atomos-update",
        messages: update::MESSAGES,
        said_on: SaidOn::Machine,
    },
    Program {
        name: "atomos-weather",
        messages: weather::MESSAGES,
        said_on: SaidOn::Machine,
    },
    Program {
        name: "every app of the atomos Desktop",
        messages: desktop::MESSAGES,
        said_on: SaidOn::Machine,
    },
    Program {
        name: "every mediator of access",
        messages: access::MESSAGES,
        said_on: SaidOn::Machine,
    },
    Program {
        name: "every program",
        messages: journal::MESSAGES,
        said_on: SaidOn::Machine,
    },
    Program {
        name: "every program on GStreamer",
        messages: gstreamer::MESSAGES,
        said_on: SaidOn::Machine,
    },
    Program {
        name: "every program that asks systemd's user database",
        messages: user_database::MESSAGES,
        said_on: SaidOn::Machine,
    },
    Program {
        name: "every program that verifies a TLS peer",
        messages: revocation::MESSAGES,
        said_on: SaidOn::Machine,
    },
    Program {
        name: "every service on a database",
        messages: database::MESSAGES,
        said_on: SaidOn::Machine,
    },
    Program {
        name: "every test",
        messages: test_kit::MESSAGES,
        said_on: SaidOn::BuildHost,
    },
    Program {
        name: "the Camera and the Sound Recorder",
        messages: microphones::MESSAGES,
        said_on: SaidOn::Machine,
    },
];

/// [`user_database::USER_DATABASE_NOT_ANSWERING`], for each program that
/// asks systemd's user database: the one place every such crate reads it
/// through, where it says it (C-WARNINGS-2).
#[must_use]
pub fn user_database_not_answering() -> &'static Entry {
    &user_database::USER_DATABASE_NOT_ANSWERING
}

/// [`user_database::USER_RECORDS_REFUSED`], for each program that asks
/// systemd's user database: the one place every such crate reads it
/// through, where it says it (C-WARNINGS-2).
#[must_use]
pub fn user_records_refused() -> &'static Entry {
    &user_database::USER_RECORDS_REFUSED
}

/// Every message of the catalogue, each with the program that says it, in
/// the order of [`PROGRAMS`].
pub fn all() -> impl Iterator<Item = (&'static Program, &'static Entry)> {
    PROGRAMS.iter().flat_map(|program| {
        program
            .messages
            .iter()
            .map(move |message| (program, *message))
    })
}

/// The `MESSAGE_ID` `entry` is said with, as the journal writes it: its
/// identifier's 32 lower-case hexadecimal digits -- what a reader or a test
/// matches a field it read against. Empty for an entry without one, which
/// the journal carries none of; every message of [`PROGRAMS`] has one.
#[must_use]
pub fn id(entry: &Entry) -> String {
    entry
        .message_id
        .map_or_else(String::new, |message_id| message_id.to_string())
}

/// The catalogue an image carries, as systemd's message catalogue writes
/// it, by the one catalogue's writer: a stanza for each message of a
/// program an image runs ([`SaidOn::Machine`]), in the order of [`all`].
/// Every image carries it as `/usr/lib/systemd/catalog/atomos.catalog`;
/// what is said on the build host alone, the build's and the test kit's,
/// ships in none -- the documentation's page holds every message
/// ([`page`]).
///
/// # Errors
///
/// [`Unsayable`](atomos_catalogue::journal::Unsayable) where a message's
/// text is not one the catalogue can say -- which this crate's tests refuse
/// of every message before it is built.
pub fn catalogue() -> Result<String, atomos_catalogue::journal::Unsayable> {
    atomos_catalogue::journal::catalogue(
        all()
            .filter(|(program, _)| program.said_on == SaidOn::Machine)
            .map(|(_, entry)| entry),
    )
}

/// Where the documentation's page of the messages lies, from the
/// repository's root: beneath the findings' pages, whose form it takes.
pub const PAGE: &str = "docs/warnings/journal/README.md";

/// The documentation's page of every message, as `cargo xtask build golden
/// --package atomos-config --test pages` writes it to [`PAGE`]: a table of
/// them, then a section for
/// each in the one page form -- its name, its title, its kind, its
/// category, what it says and what to do -- linked to the finding it names. The findings'
/// own pages take this form once they are generated from their catalogue
/// too (roadmap M3.290).
#[must_use]
pub fn page() -> String {
    let mut text = String::from(
        "<!-- @generated by `cargo xtask build golden --package atomos-config --test pages` from crates/atomos-journal/src/message/ \
         (decision 0256); never edited by hand. -->\n\n\
         # The journal's messages\n\n\
         Every entry of the journal that matters to whoever reads it afterwards -- a \
         person, an administrator, `atomos doctor`, a test -- is an instance of an entry of \
         atomos's one catalogue ([decision 0256](../../decisions/0256-one-standard-of-logging-and-diagnosis.md)): \
         found by its `MESSAGE_ID`, explained by `journalctl -x`, and described here in the \
         one page form, which the findings' pages take once they are generated from their \
         catalogue too (roadmap M3.290). A message that is no finding is of the \
         [information](../../findings.md#four-kinds) kind; one that says what the machine met is \
         a finding of the [operational](../../findings.md#four-kinds) kind: recorded and shown, \
         never acknowledged. Its name is used once among the messages and the \
         [findings](../README.md) together. What `atomos` says as it builds, and \
         what every test says, are messages of the same catalogue, said on the build \
         host to its display or a test's capture rather than to a journal, and \
         carried by no image's catalogue (decision 0256 as amended 2026-12-28).\n\n\
         | Message | Said by | What it says |\n| --- | --- | --- |\n",
    );
    for (program, entry) in all() {
        let _ = writeln!(
            text,
            "| [`{name}`](#{name}) | {} | {} |",
            program_name(program),
            entry.title,
            name = entry.id,
        );
    }
    for (program, entry) in all() {
        let _ = write!(
            text,
            "\n## {}\n\n**{}.** · Said by {} · Kind: {} · About: {} · `MESSAGE_ID={}`\n",
            entry.id,
            entry.title,
            program_name(program),
            kind(entry.kind),
            entry.category,
            entry
                .message_id
                .map_or_else(String::new, |id| id.to_string()),
        );
        if let Some(finding) = entry.logged().and_then(|logged| logged.finding) {
            let _ = write!(
                text,
                "\nThe build says the same state as the finding [`{finding}`](../{finding}.md).\n"
            );
        }
        let _ = write!(
            text,
            "\n### What it says\n\n{}\n\n### What to do\n\n",
            atomos_catalogue::journal::meaning(entry).unwrap_or_default(),
        );
        match atomos_catalogue::journal::remedies(entry).as_slice() {
            [remedy] => {
                let _ = writeln!(text, "{remedy}");
            }
            several => {
                for remedy in several {
                    let _ = writeln!(text, "- {remedy}");
                }
            }
        }
    }
    text
}

/// A message's kind as its section says it, linked to the findings'
/// explanation of the four kinds.
fn kind(kind: Kind) -> String {
    let what = match kind {
        Kind::Information => "no finding, never acknowledged",
        Kind::Operational => "recorded in the journal and shown, never acknowledged",
        Kind::Held => "held until acknowledged",
        Kind::Refused => "refused",
    };
    format!("[{}](../../findings.md#four-kinds) -- {what}", kind.word())
}

/// A program's name as the page writes it: a program's in code -- `atomos`,
/// the command line, among them --, what says a message where every program
/// does as it is.
fn program_name(program: &Program) -> String {
    if program.name == "atomos" || program.name.starts_with("atomos-") {
        format!("`{}`", program.name)
    } else {
        program.name.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use atomos_catalogue::{Category, Kind, Known};

    use super::journal::ENTRIES_LEFT_OUT;
    use super::{PROGRAMS, SaidOn, all, catalogue, id, page};

    /// Requirement: an identifier and a name name one message (decision
    /// 0256 §2, `sd-id128(3)`); a name is kebab case and every text one
    /// line, as the catalogue's format and a terminal take it; every
    /// message is an entry the journal carries -- with its `MESSAGE_ID` and
    /// its text, a logged entry's or a check's, never both -- and a logged
    /// one is known by the run alone, never acknowledged or weighed, of a
    /// category a running program meets, and of the run where it is no
    /// finding.
    /// Technique: every message of every program.
    #[test]
    fn each_message_has_an_identifier_and_a_name_of_its_own() {
        let all: Vec<_> = all().map(|(_, message)| message).collect();
        let ids: BTreeSet<u128> = all
            .iter()
            .filter_map(|message| message.message_id)
            .map(atomos_catalogue::journal::MessageId::bits)
            .collect();
        let names: BTreeSet<&str> = all.iter().map(|message| message.id).collect();
        assert_eq!(ids.len(), all.len());
        assert_eq!(names.len(), all.len());
        for message in &all {
            let kebab = |name: &str| {
                !name.is_empty()
                    && !name.starts_with('-')
                    && !name.ends_with('-')
                    && !name.contains("--")
                    && name.bytes().all(|byte| {
                        byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-'
                    })
            };
            assert!(kebab(message.id), "{}", message.id);
            assert_ne!(
                message.logged().is_some(),
                message.check().is_some(),
                "{}",
                message.id
            );
            if let Some(logged) = message.logged() {
                assert!(logged.finding.is_none_or(kebab), "{}", message.id);
                for text in [logged.explanation, logged.remedy] {
                    assert!(!text.is_empty() && !text.contains('\n'), "{}", message.id);
                }
                assert_eq!(
                    (message.known, message.subject, message.impact),
                    (Known::Operation, None, None),
                    "{}",
                    message.id
                );
                // What a running program meets is about its run, the
                // machine's security or reliability, its hardware's
                // fitness or a test of it -- never a configuration's sense,
                // what is not built, or a scan; and a message that is no
                // finding is about the run alone.
                assert!(
                    matches!(
                        message.category,
                        Category::Build
                            | Category::Security
                            | Category::Reliability
                            | Category::Hardware
                            | Category::Test
                    ),
                    "{}",
                    message.id
                );
                if message.kind == Kind::Information {
                    assert_eq!(message.category, Category::Build, "{}", message.id);
                }
            }
            assert!(
                !message.title.is_empty() && !message.title.contains('\n'),
                "{}",
                message.id
            );
            assert!(
                !message.title.ends_with('.'),
                "{}: a title is a heading, without a full stop",
                message.id
            );
        }
    }

    /// Requirement: the one catalogue's entries the journal carries --
    /// every program's messages, the checks of a running machine and
    /// systemd's foreign entries -- name one entry each by their identifier
    /// and by their `MESSAGE_ID` (decision 0256 §2, amended 2026-12-29: one
    /// space of identifiers, now that they are one type). Technique: every
    /// entry of the three, one entry listed by two programs counted once.
    /// Oracle: the uniqueness of an identifier, CONTRIBUTING §6a.
    #[test]
    fn every_entry_the_journal_carries_has_an_identifier_and_a_message_id_of_its_own() {
        let mut entries: Vec<&'static atomos_catalogue::Entry> = all()
            .map(|(_, message)| message)
            .chain(atomos_catalogue::runtime::entries::ENTRIES.iter().copied())
            .chain(atomos_catalogue::journal::systemd::ENTRIES.iter().copied())
            .collect();
        entries.sort_by_key(|entry| std::ptr::from_ref(*entry).addr());
        entries.dedup_by(|one, other| std::ptr::eq(*one, *other));
        let names: BTreeSet<&str> = entries.iter().map(|entry| entry.id).collect();
        assert_eq!(names.len(), entries.len());
        let carried: Vec<u128> = entries
            .iter()
            .filter_map(|entry| entry.message_id)
            .map(atomos_catalogue::journal::MessageId::bits)
            .collect();
        let ids: BTreeSet<u128> = carried.iter().copied().collect();
        assert_eq!(ids.len(), carried.len());
    }

    /// The programs are in the order of their names, each with a message.
    #[test]
    fn the_programs_are_in_the_order_of_their_names() {
        let names: Vec<&str> = PROGRAMS.iter().map(|program| program.name).collect();
        let mut sorted = names.clone();
        sorted.sort_unstable();
        assert_eq!(names, sorted);
        assert!(PROGRAMS.iter().all(|program| !program.messages.is_empty()));
    }

    /// An identifier is said as the journal writes it, and an entry the
    /// journal never carries has none to say (partition: with, without).
    #[test]
    fn an_identifier_is_said_as_thirty_two_hexadecimal_digits() {
        assert_eq!(id(&ENTRIES_LEFT_OUT), "fdace22a75b84508b6bb5001fb225e10");
        assert_eq!(id(&atomos_catalogue::runtime::entries::POOL_ROOM), "");
    }

    #[test]
    fn the_catalogue_is_said_as_systemd_s_message_catalogue() {
        let text = catalogue().expect("every message is one the catalogue can say");
        assert!(text.contains(
            "\n-- fdace22a75b84508b6bb5001fb225e10\nSubject: Entries left out for their number\nDefined-By: atomos\n\nOne line of"
        ));
        let machines = all()
            .filter(|(program, _)| program.said_on == SaidOn::Machine)
            .count();
        assert_eq!(text.matches("\n-- ").count(), machines);
        assert_eq!(text.matches("\nWhat to do:").count(), machines);
    }

    /// Requirement: an image's catalogue holds the messages of the
    /// programs an image runs, and the page every message (decision 0256 as
    /// amended 2026-12-28; the coordinator's ruling of 2026-12-29): the
    /// build's and the test kit's text, said on the build host alone, ships
    /// in no image. Technique: partition (a program said on a machine, one
    /// said on the build host). Oracle: specification -- each message's
    /// identifier in the catalogue, or not, and on the page.
    #[test]
    fn an_image_s_catalogue_holds_what_its_programs_say_and_the_page_every_message() {
        let (text, page) = (
            catalogue().expect("every message is one the catalogue can say"),
            page(),
        );
        let host: Vec<&str> = PROGRAMS
            .iter()
            .filter(|program| program.said_on == SaidOn::BuildHost)
            .map(|program| program.name)
            .collect();
        assert_eq!(host, ["atomos", "every test"]);
        for (program, message) in all() {
            let carried = text.contains(&format!("\n-- {}\n", id(message)));
            assert_eq!(
                carried,
                program.said_on == SaidOn::Machine,
                "{} of {}",
                message.id,
                program.name
            );
            assert!(page.contains(&format!("`MESSAGE_ID={}`", id(message))));
        }
    }

    /// Requirement: each message is filed under what it is about (decision
    /// 0154's categories, onecatalogue's review finding 8), so that a reader
    /// grouping the journal's messages by category finds a refusal of an
    /// update's signature or a failed login under security, never under the
    /// run. Technique: equivalence partitioning, one message of each
    /// category a running program meets. Oracle: the categories' definitions
    /// (`atomos_catalogue::Category`).
    #[test]
    fn a_message_is_filed_under_what_it_is_about() {
        use atomos_catalogue::Entry;

        use super::{bus, hardware_harness, login, update};

        let filed: [(&Entry, Category); 6] = [
            (&update::UPDATE_SIGNATURE_REFUSED, Category::Security),
            (&login::LOGIN_GUESS_FAILED, Category::Security),
            (&bus::BUS_LOOP_FAILED, Category::Reliability),
            (&bus::BUS_STARTED_WRONGLY, Category::Build),
            (&update::HARDWARE_BELOW_FLOOR, Category::Hardware),
            (&hardware_harness::HARDWARE_CLAIM, Category::Test),
        ];
        for (message, category) in filed {
            assert_eq!(message.category, category, "{}", message.id);
        }
        assert_eq!(bus::BUS_SERVED.kind, Kind::Information);
        assert_eq!(bus::BUS_SERVED.category, Category::Build);
    }

    /// A message that names a finding says so in the catalogue and on the
    /// page, linked to the finding's own page; one that names none says
    /// nothing of one (equivalence: with and without).
    #[test]
    fn a_message_that_names_a_finding_points_to_it_and_explains_no_more() {
        let named: Vec<_> = all()
            .filter_map(|(_, message)| message.logged().and_then(|logged| logged.finding))
            .collect();
        // An image's catalogue holds the programs an image runs alone.
        let carried: Vec<_> = all()
            .filter(|(program, _)| program.said_on == SaidOn::Machine)
            .filter_map(|(_, message)| message.logged().and_then(|logged| logged.finding))
            .collect();
        let (text, page) = (
            catalogue().expect("every message is one the catalogue can say"),
            page(),
        );
        for finding in &carried {
            assert!(
                text.contains(&format!("the finding {finding},")),
                "{finding}"
            );
        }
        for finding in &named {
            assert!(
                page.contains(&format!("[`{finding}`](../{finding}.md)")),
                "{finding}"
            );
        }
        assert_eq!(
            text.matches("The build says the same").count(),
            carried.len()
        );
        assert_eq!(page.matches("The build says the same").count(), named.len());
    }

    /// Requirement: each kind's section line names the kind and what it
    /// does, linked to the findings' explanation of the four (technique:
    /// every kind; oracle: decision 0154's kinds).
    #[test]
    fn each_kind_is_said_with_what_it_does() {
        use atomos_catalogue::Kind;
        for (kind, said) in [
            (
                Kind::Information,
                "information](../../findings.md#four-kinds) -- no finding",
            ),
            (
                Kind::Operational,
                "operational](../../findings.md#four-kinds) -- recorded",
            ),
            (
                Kind::Held,
                "held until acknowledged](../../findings.md#four-kinds) -- held",
            ),
            (
                Kind::Refused,
                "refused](../../findings.md#four-kinds) -- refused",
            ),
        ] {
            assert!(
                super::kind(kind).starts_with(&format!("[{said}")),
                "{kind:?}"
            );
        }
    }

    /// The page is the catalogue's form of a finding's page: its mark, a
    /// row and a section for each message, each section with its title,
    /// its program, its kind and identifier, what it says and what to do.
    #[test]
    fn the_page_holds_a_row_and_a_section_for_every_message() {
        let page = page();
        assert!(page.starts_with(
            "<!-- @generated by `cargo xtask build golden --package atomos-config --test pages`"
        ));
        // The findings' pages are not yet in this form: the page names the
        // row that brings them to it.
        assert!(page.contains("(roadmap M3.290)"));
        for (program, message) in all() {
            assert!(
                page.contains(&format!("| [`{0}`](#{0}) |", message.id)),
                "{}",
                message.id
            );
            let section = format!(
                "\n## {}\n\n**{}.** · Said by {} · Kind: [{}](../../findings.md#four-kinds)",
                message.id,
                message.title,
                if program.name == "atomos" || program.name.starts_with("atomos-") {
                    format!("`{}`", program.name)
                } else {
                    program.name.to_owned()
                },
                message.kind.word(),
            );
            assert!(page.contains(&section), "{section}");
            // Filed under what it is about (review onecatalogue 1, finding
            // 8): its category said beside its kind.
            assert!(
                page.contains(&format!(
                    " · About: {} · `MESSAGE_ID={}`",
                    message.category,
                    id(message)
                )),
                "{}",
                message.id
            );
            let meaning = atomos_catalogue::journal::meaning(message).unwrap_or_default();
            assert!(page.contains(&format!("\n### What it says\n\n{meaning}\n")));
            for remedy in atomos_catalogue::journal::remedies(message) {
                assert!(page.contains(&remedy), "{}", message.id);
            }
        }
        assert_eq!(page.matches("\n## ").count(), all().count());
    }
}

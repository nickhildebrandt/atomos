// SPDX-License-Identifier: Apache-2.0

//! The catalogue of the journal's messages atomos says (decision 0256):
//! every entry that matters to whoever reads the journal after the fact --
//! a person at the machine, an administrator, `atomos doctor`, a test --
//! is an instance of a [`Message`], which names it by a 128-bit identifier
//! (`MESSAGE_ID`, as `sd-id128(3)` writes one), a name, a subject, what it
//! means and what to do about it.
//!
//! The catalogue is written once, here, a module for each program that says
//! messages, and said three ways: as systemd's message catalogue
//! ([`catalogue`]; `journalctl(1)`, `--catalog`; systemd's "Journal Message
//! Catalogs"), which every image carries under `/usr/lib/systemd/catalog/`,
//! so that `journalctl -x` explains an entry of atomos's as it explains one
//! of systemd's; as the documentation's page of the messages ([`page`]), in
//! the form of a finding's page, which `cargo xtask generate messages`
//! writes to [`PAGE`]; and as the identities a test or a reader matches an
//! entry by, never by its prose, which may be reworded (M0.112).
//!
//! A message is something that happened on a running machine; a finding of
//! the configuration's catalogue (`atomos_catalogue::Entry`) is something a
//! command found about a configuration, weighed and acknowledged. They stay
//! two types, as they answer two questions, and share one name space: no
//! message is named as a finding is, and where a running machine sees the
//! state a build finds, the message names the finding ([`Message::finding`])
//! instead of explaining it again (decision 0256 §2, as amended 2026-12-25).

use std::fmt::Write as _;

use crate::entry::FieldName;

pub mod access;
pub mod archive_manager;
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
mod declaration;
pub mod desktop;
pub mod device_signer;
pub mod document_scanner;
pub mod document_store;
pub mod exchange_rates;
pub mod files;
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
pub mod polkit_agent;
pub mod pools;
pub mod portal;
pub mod preferences;
pub mod printd;
pub mod realtime;
pub mod reflect;
pub mod search;
pub mod search_feed;
pub mod secret_service;
pub mod session_manager;
pub mod settingsd;
pub mod shell;
pub mod sound_recorder;
pub mod system_monitor;
pub mod system_settings;
pub mod test_kit;
pub mod test_setup;
pub mod text_editor;
pub mod time;
pub mod unbound_reload;
pub mod update;
pub mod weather;

/// The field naming a device on a network a machine is on by its IP
/// address: the neighbour that proves a leak of the network's isolation,
/// a router or DHCP server that is not the machine, or the partner a
/// client chose. One name for every program that says one.
pub const PEER_ADDRESS: FieldName = FieldName::new("ATOMOS_PEER_ADDRESS");

/// The field naming such a device by its hardware address.
pub const PEER_HARDWARE_ADDRESS: FieldName = FieldName::new("ATOMOS_PEER_HARDWARE_ADDRESS");

/// One message of the catalogue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Message {
    /// Its identifier, 128 bits drawn at random once and never reused.
    pub id: u128,
    /// Its name, in kebab case, as a terminal shows it beside the text: one
    /// name space with the configuration's findings.
    pub name: &'static str,
    /// What it is about, in a line: the catalogue's `Subject`.
    pub subject: &'static str,
    /// What it means.
    pub explanation: &'static str,
    /// What to do about it.
    pub remedy: &'static str,
    /// The finding that names the same state, where there is one: the
    /// message names it rather than explaining it again.
    pub finding: Option<Finding>,
}

/// A finding a message names ([`Message::finding`]), by its catalogue and
/// its identifier: the configuration's, which the build says before the
/// machine runs, or the runtime catalogue's, which judges a running
/// machine (`atomos_catalogue::runtime`). Each has its page beside the
/// findings', the runtime's in a directory of their own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Finding {
    /// A finding of the configuration's catalogue (`atomos_config::warnings`).
    Configuration(&'static str),
    /// An entry of the runtime catalogue (`atomos_catalogue::runtime::entries`).
    Runtime(&'static str),
}

impl Finding {
    /// Its identifier, in kebab case.
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::Configuration(id) | Self::Runtime(id) => id,
        }
    }

    /// Its page, from the findings' directory, without `.md`: its
    /// identifier, or the runtime's directory and its identifier.
    #[must_use]
    pub fn page(self) -> String {
        match self {
            Self::Configuration(id) => id.to_owned(),
            Self::Runtime(id) => format!("runtime/{id}"),
        }
    }

    /// What names the same state, in the words before the finding's
    /// identifier, as the place it is `said` in has them.
    #[must_use]
    pub const fn named_by(self, said: Said) -> &'static str {
        match (self, said) {
            (Self::Configuration(_), Said::Catalogue) => "The build says the same as the finding",
            (Self::Configuration(_), Said::Page) => "The build says the same state as the finding",
            (Self::Runtime(_), _) => "The runtime catalogue names the same state as the finding",
        }
    }
}

/// Where a message's text is said: systemd's catalogue, or the
/// documentation's page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Said {
    /// systemd's message catalogue ([`catalogue`]).
    Catalogue,
    /// The documentation's page of the messages ([`page`]).
    Page,
}

impl Message {
    /// The identifier as the journal writes it: 32 lower-case hexadecimal
    /// digits.
    #[must_use]
    pub fn id(&self) -> String {
        format!("{:032x}", self.id)
    }
}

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
    /// Its messages.
    pub messages: &'static [&'static Message],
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

/// Every message of the catalogue, each with the program that says it, in
/// the order of [`PROGRAMS`].
pub fn all() -> impl Iterator<Item = (&'static Program, &'static Message)> {
    PROGRAMS.iter().flat_map(|program| {
        program
            .messages
            .iter()
            .map(move |message| (program, *message))
    })
}

/// The catalogue an image carries, as systemd's message catalogue writes
/// it: for each message of a program an image runs ([`SaidOn::Machine`]),
/// `-- ` and its identifier, its headers, an empty line and its text. Every
/// image carries it as `/usr/lib/systemd/catalog/atomos.catalog`; what is
/// said on the build host alone, the build's and the test kit's, ships in
/// none -- the documentation's page holds every message ([`page`]).
#[must_use]
pub fn catalogue() -> String {
    let mut text = String::from(
        "#  SPDX-License-Identifier: Apache-2.0\n#\n\
         #  atomos's messages, as journalctl -x explains them (decision 0256).\n",
    );
    let machines = all().filter(|(program, _)| program.said_on == SaidOn::Machine);
    for (_, message) in machines {
        let _ = write!(
            text,
            "\n-- {}\nSubject: {}\nDefined-By: atomos\n\n{}\n",
            message.id(),
            message.subject,
            message.explanation,
        );
        if let Some(finding) = message.finding {
            let _ = write!(
                text,
                "\n{} {}, which atomos's documentation explains.\n",
                finding.named_by(Said::Catalogue),
                finding.id()
            );
        }
        let _ = writeln!(text, "\nWhat to do: {}", message.remedy);
    }
    text
}

/// Where the documentation's page of the messages lies, from the
/// repository's root: beneath the findings' pages, whose form it takes.
pub const PAGE: &str = "docs/warnings/journal/README.md";

/// The documentation's page of every message, as `cargo xtask generate
/// messages` writes it to [`PAGE`]: a table of them, then a section for
/// each in the one page form -- its name, its subject, its kind, what it
/// says and what to do -- linked to the finding it names. The findings'
/// own pages take this form once they are generated from their catalogue
/// too (roadmap M3.290).
#[must_use]
pub fn page() -> String {
    let mut text = String::from(
        "<!-- @generated by `cargo xtask generate messages` from crates/atomos-journal/src/message/ \
         (decision 0256); never edited by hand. -->\n\n\
         # The journal's messages\n\n\
         Every entry of the journal that matters to whoever reads it afterwards -- a \
         person, an administrator, `atomos doctor`, a test -- is a message of atomos's \
         catalogue ([decision 0256](../../decisions/0256-one-standard-of-logging-and-diagnosis.md)): \
         found by its `MESSAGE_ID`, explained by `journalctl -x`, and described here in the \
         one page form, which the findings' pages take once they are generated from their \
         catalogue too (roadmap M3.290). A message is a finding of the \
         [operational](../README.md#four-kinds) kind: recorded and shown, never \
         acknowledged. Its name is used once among the messages and the \
         [findings](../README.md) together. What `atomos` says as it builds, and \
         what every test says, are messages of the same catalogue, said on the build \
         host to its display or a test's capture rather than to a journal, and \
         carried by no image's catalogue (decision 0256 as amended 2026-12-28).\n\n\
         | Message | Said by | What it says |\n| --- | --- | --- |\n",
    );
    for (program, message) in all() {
        let _ = writeln!(
            text,
            "| [`{name}`](#{name}) | {} | {} |",
            program_name(program),
            message.subject,
            name = message.name,
        );
    }
    for (program, message) in all() {
        let _ = write!(
            text,
            "\n## {}\n\n**{}.** · Said by {} · Kind: [operational](../README.md#four-kinds) -- \
             recorded in the journal and shown, never acknowledged · `MESSAGE_ID={}`\n",
            message.name,
            message.subject,
            program_name(program),
            message.id(),
        );
        if let Some(finding) = message.finding {
            let _ = write!(
                text,
                "\n{} [`{}`](../{}.md).\n",
                finding.named_by(Said::Page),
                finding.id(),
                finding.page()
            );
        }
        let _ = write!(
            text,
            "\n### What it says\n\n{}\n\n### What to do\n\n{}\n",
            message.explanation, message.remedy
        );
    }
    text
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

    use super::journal::ENTRIES_LEFT_OUT;
    use super::{Finding, PROGRAMS, Said, SaidOn, all, catalogue, page};

    /// Requirement: an identifier and a name name one message (decision
    /// 0256 §2, `sd-id128(3)`); a name is kebab case and every text one
    /// line, as the catalogue's format and a terminal take it. Technique:
    /// every message of every program.
    #[test]
    fn each_message_has_an_identifier_and_a_name_of_its_own() {
        let all: Vec<_> = all().map(|(_, message)| message).collect();
        let ids: BTreeSet<u128> = all.iter().map(|message| message.id).collect();
        let names: BTreeSet<&str> = all.iter().map(|message| message.name).collect();
        assert_eq!(ids.len(), all.len());
        assert_eq!(names.len(), all.len());
        for message in &all {
            assert_ne!(message.id, 0, "{}", message.name);
            let kebab = |name: &str| {
                !name.is_empty()
                    && !name.starts_with('-')
                    && !name.ends_with('-')
                    && !name.contains("--")
                    && name.bytes().all(|byte| {
                        byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-'
                    })
            };
            assert!(kebab(message.name), "{}", message.name);
            assert!(
                message.finding.is_none_or(|finding| kebab(finding.id())),
                "{}",
                message.name
            );
            for text in [message.subject, message.explanation, message.remedy] {
                assert!(!text.is_empty() && !text.contains('\n'), "{}", message.name);
            }
            assert!(
                !message.subject.ends_with('.'),
                "{}: a subject is a heading, without a full stop",
                message.name
            );
        }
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

    #[test]
    fn an_identifier_is_said_as_thirty_two_hexadecimal_digits() {
        assert_eq!(ENTRIES_LEFT_OUT.id(), "fdace22a75b84508b6bb5001fb225e10");
    }

    #[test]
    fn the_catalogue_is_said_as_systemd_s_message_catalogue() {
        let text = catalogue();
        assert!(text.contains(
            "\n-- fdace22a75b84508b6bb5001fb225e10\nSubject: Entries left out for their number\nDefined-By: atomos\n\nOne line of"
        ));
        let machines = all()
            .filter(|(program, _)| program.said_on == SaidOn::Machine)
            .count();
        assert_eq!(text.matches("\n-- ").count(), machines);
        assert_eq!(text.matches("\nWhat to do: ").count(), machines);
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
        let (text, page) = (catalogue(), page());
        let host: Vec<&str> = PROGRAMS
            .iter()
            .filter(|program| program.said_on == SaidOn::BuildHost)
            .map(|program| program.name)
            .collect();
        assert_eq!(host, ["atomos", "every test"]);
        for (program, message) in all() {
            let carried = text.contains(&format!("\n-- {}\n", message.id()));
            assert_eq!(
                carried,
                program.said_on == SaidOn::Machine,
                "{} of {}",
                message.name,
                program.name
            );
            assert!(page.contains(&format!("`MESSAGE_ID={}`", message.id())));
        }
    }

    /// A message that names a finding says so in the catalogue and on the
    /// page, linked to the finding's own page; one that names none says
    /// nothing of one (equivalence: with and without).
    #[test]
    fn a_message_that_names_a_finding_points_to_it_and_explains_no_more() {
        let named: Vec<_> = all().filter_map(|(_, message)| message.finding).collect();
        // An image's catalogue holds the programs an image runs alone.
        let carried: Vec<_> = all()
            .filter(|(program, _)| program.said_on == SaidOn::Machine)
            .filter_map(|(_, message)| message.finding)
            .collect();
        let (text, page) = (catalogue(), page());
        for finding in &carried {
            assert!(
                text.contains(&format!(
                    "{} {},",
                    finding.named_by(Said::Catalogue),
                    finding.id()
                )),
                "{finding:?}"
            );
        }
        for finding in &named {
            assert!(
                page.contains(&format!(
                    "{} [`{}`](../{}.md)",
                    finding.named_by(Said::Page),
                    finding.id(),
                    finding.page()
                )),
                "{finding:?}"
            );
        }
        let said = |text: &str| {
            text.matches("The build says the same").count()
                + text
                    .matches("The runtime catalogue names the same state")
                    .count()
        };
        assert_eq!(said(&text), carried.len());
        assert_eq!(said(&page), named.len());
    }

    /// A finding's page lies beside the findings', the runtime catalogue's
    /// in its own directory (docs/warnings/runtime/), and each kind is
    /// named by what says it: the build, or the runtime catalogue
    /// (equivalence: the two kinds of finding, in the two places).
    #[test]
    fn a_finding_is_linked_to_its_catalogue_s_page_and_named_by_what_says_it() {
        let configuration = Finding::Configuration("vault-not-opened");
        let runtime = Finding::Runtime("unit-failed");
        assert_eq!(
            (configuration.id(), configuration.page()),
            ("vault-not-opened", "vault-not-opened".to_owned())
        );
        assert_eq!(
            (runtime.id(), runtime.page()),
            ("unit-failed", "runtime/unit-failed".to_owned())
        );
        assert_eq!(
            configuration.named_by(Said::Catalogue),
            "The build says the same as the finding"
        );
        assert_eq!(
            configuration.named_by(Said::Page),
            "The build says the same state as the finding"
        );
        for said in [Said::Catalogue, Said::Page] {
            assert_eq!(
                runtime.named_by(said),
                "The runtime catalogue names the same state as the finding"
            );
        }
    }

    /// The page is the catalogue's form of a finding's page: its mark, a
    /// row and a section for each message, each section with its subject,
    /// its program, its kind and identifier, what it says and what to do.
    #[test]
    fn the_page_holds_a_row_and_a_section_for_every_message() {
        let page = page();
        assert!(page.starts_with("<!-- @generated by `cargo xtask generate messages`"));
        // The findings' pages are not yet in this form: the page names the
        // row that brings them to it.
        assert!(page.contains("(roadmap M3.290)"));
        for (program, message) in all() {
            assert!(
                page.contains(&format!("| [`{0}`](#{0}) |", message.name)),
                "{}",
                message.name
            );
            let section = format!(
                "\n## {}\n\n**{}.** · Said by {}",
                message.name,
                message.subject,
                if program.name == "atomos" || program.name.starts_with("atomos-") {
                    format!("`{}`", program.name)
                } else {
                    program.name.to_owned()
                }
            );
            assert!(page.contains(&section), "{section}");
            assert!(page.contains(&format!("`MESSAGE_ID={}`", message.id())));
            assert!(page.contains(&format!("\n### What it says\n\n{}\n", message.explanation)));
            assert!(page.contains(&format!("\n### What to do\n\n{}\n", message.remedy)));
        }
        assert_eq!(page.matches("\n## ").count(), all().count());
    }
}

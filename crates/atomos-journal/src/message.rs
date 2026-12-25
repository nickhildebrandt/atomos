// SPDX-License-Identifier: Apache-2.0

//! The catalogue of the journal's messages atomos says (decision 0256):
//! every entry that matters to whoever reads the journal after the fact --
//! a person at the machine, an administrator, `atomos doctor`, a test --
//! is an instance of a [`Message`], which names it by a 128-bit identifier
//! (`MESSAGE_ID`, as `sd-id128(3)` writes one), a name, a subject, what it
//! means and what to do about it.
//!
//! The catalogue is written once, here, and said as systemd's message
//! catalogue (`journalctl(1)`, `--catalog`; systemd's "Journal Message
//! Catalogs"), which every image carries under `/usr/lib/systemd/catalog/`:
//! `journalctl -x` explains an entry of atomos's as it explains one of
//! systemd's. A test reads what entries a test or a reader matches by their
//! identifier, never by their prose, which may be reworded (M0.112).

use std::fmt::Write as _;

/// One message of the catalogue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Message {
    /// Its identifier, 128 bits drawn at random once and never reused.
    pub id: u128,
    /// Its name, in kebab case, as a terminal shows it beside the text.
    pub name: &'static str,
    /// What it is about, in a line: the catalogue's `Subject`.
    pub subject: &'static str,
    /// What it means.
    pub explanation: &'static str,
    /// What to do about it.
    pub remedy: &'static str,
}

impl Message {
    /// The identifier as the journal writes it: 32 lower-case hexadecimal
    /// digits.
    #[must_use]
    pub fn id(&self) -> String {
        format!("{:032x}", self.id)
    }
}

/// A program left out entries of one line of its source, for their number:
/// [`crate::limit`].
pub static ENTRIES_LEFT_OUT: Message = Message {
    id: 0xfdac_e22a_75b8_4508_b6bb_5001_fb22_5e10,
    name: "entries-left-out",
    subject: "Entries left out for their number",
    explanation: "One line of the program's source said more entries within \
                  the interval than the journal takes from it, and the rest \
                  were left out, counted. The entry names the line, how many \
                  were left out and in how long. A program that says the same \
                  thing that often is usually caught in a loop: something it \
                  needs failing again at once, such as a permission refused \
                  or a peer that is not there.",
    remedy: "Read the entries of the same program just before this one: the \
             first of the run says what failed. Mend that cause; the entries \
             stop by themselves.",
};

/// The hardware test harness measured a claim of the machine's hardware
/// and recorded it (decision 0263): every record of the program.
pub static HARDWARE_CLAIM: Message = Message {
    id: 0x7d7c_86db_3e45_46c5_a5ce_95cb_b7ef_a89f,
    name: "hardware-claim",
    subject: "A claim of the hardware measured on this machine",
    explanation: "The hardware test harness measured one claim of this \
                  machine's hardware -- sleep, the lid, power, heat, the \
                  GPU, the input's latency -- and recorded it here, beside \
                  what the machine's services said at the time. \
                  ATOMOS_CLAIM names the claim, ATOMOS_VERDICT says whether \
                  it held, failed, was unmet or invalid, or was recorded for \
                  its trend, ATOMOS_REQUIREMENTS names what it verifies, \
                  each ATOMOS_MEASURE_ field is a measure with its unit, and \
                  ATOMOS_RECORD is the record whole.",
    remedy: "Nothing, where it held or was recorded. Where it failed, read \
             the record's evidence and the entries of the machine's \
             services around it; where it was invalid, measure it again; \
             where it was unmet, give the claim what it needs.",
};

/// A device on a network whose clients its provider keeps apart reached
/// this machine directly, past the provider (research network-isolation
/// §6.1, roadmap M5.74): raised once for the network, by `atomos-node
/// observe-isolation`, and ended by [`ISOLATION_LEAK_CLEARED`].
pub static ISOLATION_LEAK: Message = Message {
    id: 0xddde_7bb8_294a_f65a_b4d6_ee38_578b_1b48,
    name: "isolation-leak",
    subject: "A device reaches this machine directly on a network kept apart",
    explanation: "On a network whose provider keeps its clients apart, every \
                  neighbour this machine has resolves to the provider's own \
                  hardware address: what one client sends another passes the \
                  provider, which forwards only what a machine of the project \
                  opens there. This machine's neighbour table holds a neighbour \
                  on the network, in a state the kernel confirmed, under a \
                  hardware address the provider does not answer with: a frame \
                  went between this machine and that device directly, so the \
                  switch or access point between them does not keep its ports \
                  apart, and the network's isolation does not hold there. \
                  ATOMOS_NETWORK names the network, ATOMOS_PEER_ADDRESS and \
                  ATOMOS_PEER_HARDWARE_ADDRESS the first such neighbour, \
                  ATOMOS_PROVIDER_HARDWARE_ADDRESSES what the provider answers \
                  with. It is said once for the network in a run of the \
                  observer, however many such neighbours there are, until a \
                  look at the table finds none; a new run says it again \
                  while it lasts.",
    remedy: "Keep the clients apart on the switch or access point the network \
             runs over: protected ports or an isolated private VLAN, the \
             provider's port the one that reaches every other; client \
             isolation on an access point, across its access points too. \
             Until then the devices on that switch reach each other and this \
             machine directly, past the provider's firewall. The finding is \
             about the wiring and changes nothing on the network. The \
             kernel keeps the entry that proves it while it holds few \
             neighbours, until the interface goes down: once the ports are \
             kept apart, ip neigh flush dev and the network's name let it \
             learn its neighbours anew, and the finding ends.",
};

/// No neighbour on a network kept apart reaches this machine directly any
/// more: the end of an [`ISOLATION_LEAK`] of the network.
pub static ISOLATION_LEAK_CLEARED: Message = Message {
    id: 0x059d_caaa_aa84_6595_6cca_1f5e_aeee_ad94,
    name: "isolation-leak-cleared",
    subject: "No device reaches this machine directly on a network kept apart",
    explanation: "The isolation leak said earlier for the network \
                  ATOMOS_NETWORK names has ended: every neighbour this \
                  machine still has there in a state the kernel confirmed \
                  resolves to the provider's own hardware address. It says \
                  that no direct path is known now, not that the switch keeps \
                  its ports apart: a device that reaches this machine directly \
                  again raises the leak again.",
    remedy: "Nothing, where the switch or access point was set to keep its \
             ports apart. Where nothing was changed, the kernel forgot the \
             device that reached this machine, and the leak is said again \
             when it reaches it directly once more.",
};

/// Every message of the catalogue, in the order of their names.
pub static MESSAGES: &[&Message] = &[
    &ENTRIES_LEFT_OUT,
    &HARDWARE_CLAIM,
    &ISOLATION_LEAK,
    &ISOLATION_LEAK_CLEARED,
];

/// The catalogue as systemd's message catalogue writes it: for each
/// message, `-- ` and its identifier, its headers, an empty line and its
/// text. Every image carries it as `/usr/lib/systemd/catalog/atomos.catalog`.
#[must_use]
pub fn catalogue() -> String {
    let mut text = String::from(
        "#  SPDX-License-Identifier: Apache-2.0\n#\n\
         #  atomos's messages, as journalctl -x explains them (decision 0256).\n",
    );
    for message in MESSAGES {
        let _ = write!(
            text,
            "\n-- {}\nSubject: {}\nDefined-By: atomos\n\n{}\n\nWhat to do: {}\n",
            message.id(),
            message.subject,
            message.explanation,
            message.remedy
        );
    }
    text
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::{ENTRIES_LEFT_OUT, MESSAGES, catalogue};

    #[test]
    fn each_message_has_an_identifier_and_a_name_of_its_own_in_name_order() {
        let ids: BTreeSet<u128> = MESSAGES.iter().map(|message| message.id).collect();
        let names: Vec<&str> = MESSAGES.iter().map(|message| message.name).collect();
        assert_eq!(ids.len(), MESSAGES.len());
        let mut sorted = names.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(names, sorted);
        for message in MESSAGES {
            assert_ne!(message.id, 0, "{}", message.name);
            assert!(
                message
                    .name
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte == b'-'),
                "{}",
                message.name
            );
            for text in [message.subject, message.explanation, message.remedy] {
                assert!(!text.is_empty() && !text.contains('\n'), "{}", message.name);
            }
        }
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
        assert_eq!(text.matches("\n-- ").count(), MESSAGES.len());
    }
}

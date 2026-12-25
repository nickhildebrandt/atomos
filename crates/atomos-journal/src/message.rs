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

/// A client of a network this machine hands addresses out on asked DHCP
/// for a name it may not have, and its lease was named nothing (decision
/// 0076): said once by `atomos-lease-names` for as long as it asks.
pub static LEASE_NAME_REFUSED: Message = Message {
    id: 0xde4a_8ce0_c49f_4e2c_92cc_df02_eb38_600d,
    name: "lease-name-refused",
    subject: "A lease refused the name its client asked for",
    explanation: "A client asked this machine's DHCP server for a name, and \
                  its address is answered by no name: the name is one no \
                  client is given (wpad, isatap, localhost), one the network \
                  publishes already, the name of a machine of the project \
                  that its file binds to another hardware address or to \
                  none, or one another lease holds while that lease lasts. \
                  ATOMOS_LEASE_NAME names the name, ATOMOS_HARDWARE the \
                  hardware address that asked, ATOMOS_ADDRESS the address \
                  it was leased and ATOMOS_REASON why: never, published, \
                  reserved or held. It is said once, and again only after \
                  the client stopped asking and came back.",
    remedy: "Nothing, where the client is not the one the name belongs to: \
             the name stays its owner's. Where it is, give the machine \
             another name, or its hardware address in the project's file \
             of machines; a name held by another lease is free once that \
             lease ends.",
};

/// Every message of the catalogue, in the order of their names.
pub static MESSAGES: &[&Message] = &[&ENTRIES_LEFT_OUT, &HARDWARE_CLAIM, &LEASE_NAME_REFUSED];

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

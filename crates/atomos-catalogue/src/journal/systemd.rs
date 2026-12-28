// SPDX-License-Identifier: MIT OR Apache-2.0

//! systemd's own messages that atomos reads, each a foreign entry of the
//! one catalogue (roadmap M0.613):
//! systemd's `MESSAGE_ID` and its subject as systemd's catalogue says it
//! (`catalog/systemd.catalog.in`, read from systemd 257.13's), and no text of
//! atomos's -- so that a reader selects one of them through its entry, as
//! it selects one of atomos's, and never by an identifier written by hand,
//! while atomos writes no stanza and no page of them: systemd's catalogue,
//! which every image carries beside atomos's, explains them.

use super::MessageId;
use crate::{Category, Entry, Kind, Known};

/// systemd's message `message_id` named `id`, with systemd's subject
/// `title`, of `kind`: about what the service manager met or did on the
/// machine it ran on, known by that alone, never acknowledged or weighed,
/// and with no text of atomos's.
const fn foreign(id: &'static str, kind: Kind, title: &'static str, message_id: u128) -> Entry {
    Entry {
        id,
        category: Category::Build,
        kind,
        known: Known::Operation,
        subject: None,
        title,
        impact: None,
        explanation: crate::Explanation::Foreign,
        message_id: Some(MessageId::new(message_id)),
    }
}

/// `SD_MESSAGE_UNIT_STARTING`: a unit's start begun.
pub static UNIT_STARTING: Entry = foreign(
    "systemd-unit-starting",
    Kind::Information,
    "A start job for unit @UNIT@ has begun execution",
    0x7d49_58e8_42da_4a75_8f6c_1cdc_7b36_dcc5,
);

/// `SD_MESSAGE_UNIT_STARTED`: a unit's start finished well.
pub static UNIT_STARTED: Entry = foreign(
    "systemd-unit-started",
    Kind::Information,
    "A start job for unit @UNIT@ has finished successfully",
    0x39f5_3479_d3a0_45ac_8e11_7862_4823_1fbf,
);

/// `SD_MESSAGE_UNIT_STOPPING`: a stop asked of a unit, whatever its result.
pub static UNIT_STOPPING: Entry = foreign(
    "systemd-unit-stopping",
    Kind::Information,
    "A stop job for unit @UNIT@ has begun execution",
    0xde5b_426a_63be_47a7_b6ac_3eaa_c82e_2f6f,
);

/// `SD_MESSAGE_UNIT_SUCCESS`: a unit's run ended well.
pub static UNIT_SUCCEEDED: Entry = foreign(
    "systemd-unit-succeeded",
    Kind::Information,
    "Unit succeeded",
    0x7ad2_d189_f7e9_4e70_a38c_7813_5491_2448,
);

/// `SD_MESSAGE_UNIT_FAILURE_RESULT`: a unit's run failed -- killed, by the
/// kernel's OOM killer too, or ended badly.
pub static UNIT_FAILED: Entry = foreign(
    "systemd-unit-failed",
    Kind::Operational,
    "Unit failed",
    0xd9b3_73ed_55a6_4feb_8242_e02d_be79_a49c,
);

/// `SD_MESSAGE_UNIT_RESOURCES`: what a unit's run consumed, said as it is
/// gone, however it ended.
pub static UNIT_RESOURCES: Entry = foreign(
    "systemd-unit-resources",
    Kind::Information,
    "Resources consumed by unit runtime",
    0xae8f_7b86_6b03_47b9_af31_fe1c_80b1_27c0,
);

/// `SD_MESSAGE_JOURNAL_USAGE`: journald's word of a journal's use -- its
/// path, and the share of its file system it may take.
pub static JOURNAL_USAGE: Entry = foreign(
    "systemd-journal-usage",
    Kind::Information,
    "Disk space used by the journal",
    0xec38_7f57_7b84_4b8f_a948_f33c_ad9a_75e6,
);

/// Every foreign entry, in the order declared: each one a reader of
/// atomos's selects.
pub static ENTRIES: &[&Entry] = &[
    &UNIT_STARTING,
    &UNIT_STARTED,
    &UNIT_STOPPING,
    &UNIT_SUCCEEDED,
    &UNIT_FAILED,
    &UNIT_RESOURCES,
    &JOURNAL_USAGE,
];

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::{ENTRIES, foreign};
    use crate::Kind;
    use crate::journal::MessageId;

    /// Requirement: a foreign entry carries systemd's identifier and
    /// subject and no text of atomos's, each identifier and name once
    /// (technique: every entry; oracle: systemd 257.13's catalogue, the
    /// subjects as it writes them, and `sd-messages.h`'s identifiers).
    #[test]
    fn each_foreign_entry_is_systemd_s_identifier_and_subject_alone() {
        let ids: BTreeSet<String> = ENTRIES
            .iter()
            .filter_map(|entry| entry.message_id)
            .map(|id| id.to_string())
            .collect();
        assert_eq!(
            ids,
            BTreeSet::from(
                [
                    "7d4958e842da4a758f6c1cdc7b36dcc5",
                    "39f53479d3a045ac8e11786248231fbf",
                    "de5b426a63be47a7b6ac3eaac82e2f6f",
                    "7ad2d189f7e94e70a38c781354912448",
                    "d9b373ed55a64feb8242e02dbe79a49c",
                    "ae8f7b866b0347b9af31fe1c80b127c0",
                    "ec387f577b844b8fa948f33cad9a75e6",
                ]
                .map(str::to_owned)
            )
        );
        // Made at run time as at compile time: systemd's identifier and
        // subject, and nothing of atomos's.
        let made = foreign("systemd-x", Kind::Information, "X", 1);
        assert_eq!(
            (made.message_id, made.title, made.check(), made.logged()),
            (Some(MessageId::new(1)), "X", None, None)
        );
        let names: BTreeSet<&str> = ENTRIES.iter().map(|entry| entry.id).collect();
        assert_eq!(names.len(), ENTRIES.len());
        for entry in ENTRIES {
            assert!(entry.id.starts_with("systemd-"), "{}", entry.id);
            assert!(
                entry.logged().is_none() && entry.check().is_none(),
                "{}",
                entry.id
            );
        }
    }
}

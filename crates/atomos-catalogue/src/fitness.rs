// SPDX-License-Identifier: Apache-2.0

//! The entries the hardware's fitness rules raise
//! (`atomos_hardware::fitness`, decision 0099 as amended 2026-12-24,
//! D-20261224-0220): declared here, in the leaf beneath both, so that a rule
//! names the `&'static` [`Entry`] its finding is -- its kind, its impact and
//! its title read from the entry, never written a second time beside it --
//! and the configuration's catalogue (`atomos_config::warnings::CATALOGUE`),
//! which the rules' crate cannot reach, lists the same entry, its page and
//! its acknowledgement with it (decision 0154, roadmap M0.613).

use crate::{Category, Entry, Kind, Known, Severity};

/// The kernel of a machine of its own says its processor is affected by a
/// flaw and no mitigation in effect (D-20261224-0220; the rule
/// `atomos_hardware::fitness::PROCESSOR_VULNERABLE`): a program on the
/// machine may read what another keeps -- a limit of the processor or its
/// firmware, never raised in a virtual machine, whose processor is its
/// host's.
pub static PROCESSOR_VULNERABLE: Entry = Entry {
    id: "processor-vulnerable",
    category: Category::Hardware,
    kind: Kind::Held,
    known: Known::Hardware,
    subject: None,
    title: "The processor has a flaw the kernel leaves unmitigated",
    impact: Some(Severity::High),
    check: None,
    message_id: None,
    logged: None,
};

/// Every entry a fitness rule raises, in the order of the rules.
pub static ENTRIES: &[&Entry] = &[&PROCESSOR_VULNERABLE];

#[cfg(test)]
mod tests {
    use super::ENTRIES;
    use crate::{Category, Known};

    /// Requirement: an entry of the hardware's rules is about the hardware,
    /// known only on the machine's own -- what neither `validate` nor
    /// `build` can say is raised (decision 0154's `Known::Hardware`) -- and
    /// every held one weighs its own impact. Technique: exhaustive over the
    /// entries. Oracle: decision 0154's table.
    #[test]
    fn every_entry_of_a_fitness_rule_is_the_hardware_s_known_on_the_machine() {
        assert_eq!(ENTRIES.len(), 1, "processor-vulnerable's alone");
        for entry in ENTRIES {
            assert_eq!(entry.category, Category::Hardware, "{}", entry.id);
            assert_eq!(entry.known, Known::Hardware, "{}", entry.id);
            assert_eq!(
                entry.impact.is_some(),
                entry.kind == crate::Kind::Held,
                "{}",
                entry.id
            );
            assert!(entry.check.is_none() && entry.message_id.is_none());
        }
    }
}

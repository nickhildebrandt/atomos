// SPDX-License-Identifier: MIT OR Apache-2.0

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

/// The memory of a machine of its own is not encrypted where its processor
/// can encrypt it -- Intel's TME the firmware left off, AMD's SME the
/// firmware does not allow (roadmap M4.202; the rule
/// `atomos_hardware::fitness::MEMORY_READABLE_AFTER_RESET`): a reset into a
/// thief's program, or a module taken out, reads every key the machine
/// holds. A processor that cannot is the plain fact, no finding (the
/// coordinator's ruling of 2026-12-30 on attack-r34 (2)).
pub static MEMORY_READABLE_AFTER_RESET: Entry = Entry {
    id: "memory-readable-after-reset",
    category: Category::Hardware,
    kind: Kind::Held,
    known: Known::Hardware,
    subject: None,
    title: "The memory is not encrypted where the processor can encrypt it",
    impact: Some(Severity::Medium),
    check: None,
    message_id: None,
    logged: None,
};

/// A graphics card whose driver refuses it while the kernel encrypts memory
/// with AMD's SME, which every image's command line asks for: AMD's Raven
/// family, whose screen stays on the firmware's picture without its driver
/// (roadmap M4.202; the rule
/// `atomos_hardware::fitness::GRAPHICS_REFUSED_BY_MEMORY_ENCRYPTION`).
pub static GRAPHICS_REFUSED_BY_MEMORY_ENCRYPTION: Entry = Entry {
    id: "graphics-refused-by-memory-encryption",
    category: Category::Hardware,
    kind: Kind::Held,
    known: Known::Hardware,
    subject: None,
    title: "The graphics' driver refuses the GPU while memory is encrypted",
    impact: Some(Severity::Medium),
    check: None,
    message_id: None,
    logged: None,
};

/// A device of a function the configuration uses -- Wi-Fi, a screen,
/// sound, a camera, Bluetooth -- that no driver of the image's takes, where
/// no device of its function works (M8.46, D-20261224-0220; the rule
/// `atomos_hardware::fitness::DEVICE_WITHOUT_DRIVER`): a limit of the
/// kernel's support for the hardware, one finding a device.
pub static DEVICE_WITHOUT_DRIVER: Entry = Entry {
    id: "device-without-driver",
    category: Category::Hardware,
    kind: Kind::Held,
    known: Known::Hardware,
    subject: Some("device, by where it sits -- `0000:02:00.0` on PCI, `1-2` on USB"),
    title: "The image has no driver for a device the machine uses",
    impact: Some(Severity::Medium),
    check: None,
    message_id: None,
    logged: None,
};

/// Every entry a fitness rule raises, in the order of the rules.
pub static ENTRIES: &[&Entry] = &[
    &PROCESSOR_VULNERABLE,
    &MEMORY_READABLE_AFTER_RESET,
    &GRAPHICS_REFUSED_BY_MEMORY_ENCRYPTION,
    &DEVICE_WITHOUT_DRIVER,
];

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
        assert_eq!(
            ENTRIES.len(),
            4,
            "the processor's flaw, the memory's encryption and a device without a driver"
        );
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

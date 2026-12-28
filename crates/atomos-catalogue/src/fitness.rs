// SPDX-License-Identifier: Apache-2.0

//! The entries the hardware's fitness rules raise
//! (`atomos_hardware::fitness`, decision 0099 as amended 2026-12-24,
//! D-20261224-0220): declared here, in the leaf beneath both, so that a rule
//! names the `&'static` [`Entry`] its finding is -- its kind, its impact and
//! its title read from the entry, never written a second time beside it --
//! and the configuration's catalogue (`atomos_config::warnings::catalogue`),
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
    explanation: crate::Explanation::Written(&crate::Written {
        says: "The machine's kernel says, for one flaw of its processor or more, that the \
               processor is affected and no mitigation is in effect, and names each flaw with what \
               the kernel says of it -- one finding for the processor, every flaw in \
               it:\n\n```text\nwarning[processor-vulnerable]: the kernel says the processor is \
               affected, and no mitigation in effect, by spec_store_bypass \
               (Vulnerable)\n```\n\nWhere a flaw lacks microcode on the image that runs, it says \
               what that means and what mends it:\n\n```text\nwarning[processor-vulnerable]: the \
               kernel says the processor is affected, and no mitigation in effect, by tsa \
               (Vulnerable: Clear CPU buffers attempted, no microcode) -- the image's microcode is \
               loaded and lacks the fix: update the machine's firmware to its maker's newest; \
               until then the flaw stays open, and a program on the machine may read what another \
               keeps\n```\n\nIt is raised where the machine's hardware is known: by `atomos \
               install` before it writes anything, and by `atomos doctor --image` -- never by a \
               build, which knows no machine's hardware ([the requirements](../requirements.md), \
               [decision 0099](../decisions/0099-hardware-requirements-per-image.md)).\n\n### When \
               it is raised, and when not\n\nOnly on a fact read where it is authoritative \
               (D-20261224-0220): each line the kernel writes in \
               `/sys/devices/system/cpu/vulnerabilities` that begins with `Vulnerable` -- in the \
               kernel's own words (its ABI, `Documentation/ABI/testing/sysfs-devices-system-cpu`), \
               `CPU is affected and no mitigation in effect`. The lines are the running kernel's: \
               where it was started with `mitigations=off`, they say that, and the flaws are not \
               judged. atomos sets no `mitigations=off`, so on it such a line is the processor's, \
               or the microcode's that runs now. The command line is read only where a line says \
               `Vulnerable`: from `/proc/cmdline` by `atomos doctor` and `atomos install`, and by \
               the updater's hardware unit and atomos Setup from the copy systemd hands each, \
               since their units' `ProcSubset=pid` hides `/proc/cmdline`; where it is not there, \
               the flaws are unread, never judged as if the kernel had been started with its \
               mitigations on.\n\n- **Never in a virtual machine.** Its processor is its host's, \
               and what the guest's kernel says of it is the host's to answer: an Azure VM's \
               kernel says three flaws `Vulnerable`, two of them for want of a microcode the \
               hypervisor hides. Any sign of a hypervisor makes the machine a virtual one -- the \
               processor's hypervisor bit, the kernel's `/sys/hypervisor`, Hyper-V's bus, a \
               hypervisor's name in the firmware -- and the flaws are then said once as not \
               judged, never as a warning.\n- **A flaw the kernel says lacks microcode is judged \
               where the image runs.** It lacks the microcode that runs now. On an image that \
               carries none, a virtual machine's, it is its host's, which loads the microcode, \
               and no finding of this machine's. Where the image carries the microcode -- every \
               real machine's -- and runs (the installed machine, or the project's installer \
               medium, which starts the image's own UKI), its early microcode is loaded and the flaw is still open: it is raised like any other, with what mends \
               it. Where another system runs, it is said as not judged, naming the command that \
               judges it: `atomos doctor --image` on the machine once it runs the image. Whether \
               the image runs is told by the running system's identity, the `IMAGE_ID` and \
               `IMAGE_VERSION` that `atomos-init` writes into `/etc/os-release` from the measured \
               image, against the build's record -- never guessed from the configuration; an \
               identity that is not known is another system's.\n- **Not where the kernel lists no \
               flaws**: then nothing is known, and the flaws are said as not judged, with why. A \
               file of the list that cannot be read is warned of as \
               [`hardware-unread`](hardware-unread.md).",
        matters: "A program on the machine may read what another program, or the kernel, keeps -- \
                  a key among it. It is a limit of this processor or of its firmware, not of \
                  atomos: the kernel and the microcode the machine runs have no mitigation for it.",
        example: None,
        remedy: "Update the machine's firmware to its maker's newest, which usually brings the \
                 microcode the mitigation needs; or use another machine. Where neither is possible, \
                 acknowledge it with why this machine is right anyway. The acknowledgement is the \
                 machine's configuration's:\n\n```yaml\nacknowledge:\n  - warning: \
                 processor-vulnerable\n    because: <why this machine is right \
                 anyway>\n```\n\n`atomos install` writes nothing until the warning is \
                 acknowledged. The build's record carries the acknowledgement, so `atomos doctor` \
                 says it as the installer does.",
    }),
    message_id: None,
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
            assert!(entry.check().is_none() && entry.message_id.is_none());
        }
    }
}

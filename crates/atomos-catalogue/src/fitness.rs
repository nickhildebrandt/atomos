// SPDX-License-Identifier: MIT OR Apache-2.0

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
    explanation: crate::Explanation::Written(&crate::Written {
        says: "The machine's processor can encrypt its memory under a key it makes at each \
               power-on and never shows, and the firmware has it off. The finding names the \
               processor's way and what switches it \
               on:\n\n```text\nwarning[memory-readable-after-reset]: the memory is not encrypted, \
               so that a reset into a program of a thief's own, or a memory module taken out, \
               reads every key and every open file it holds: the processor has Intel's Total \
               Memory Encryption (TME), and it is off -- switch Total Memory Encryption on in the \
               firmware's settings\n```\n\nOn an AMD \
               processor:\n\n```text\nwarning[memory-readable-after-reset]: the memory is not \
               encrypted, so that a reset into a program of a thief's own, or a memory module \
               taken out, reads every key and every open file it holds: the processor has AMD's \
               Secure Memory Encryption (SME), and it is off -- switch Secure Memory Encryption, \
               or Transparent SME, on in the firmware's settings\n```\n\nOn an AMD processor \
               beside AMD's Raven graphics, whose driver refuses them under SME and not under \
               TSME, for an image with a desktop or a kiosk on the screen (an image that draws on \
               no card is told the line above):\n\n```text\nwarning[memory-readable-after-reset]: \
               the memory is not encrypted, so that a reset into a program of a thief's own, or a \
               memory module taken out, reads every key and every open file it holds: the \
               processor has AMD's Secure Memory Encryption (SME), and it is off -- switch \
               Transparent SME on in the firmware's settings, and Secure Memory Encryption off: \
               amdgpu refuses AMD's card 1002:15dd at 0000:05:00.0, of AMD's Raven family, under \
               SME, never under TSME, which encrypts memory all the same\n```\n\nIt is raised \
               where the machine's hardware is known: by `atomos install` before it writes \
               anything, and by `atomos doctor --image` -- never by a build, which knows no \
               machine's hardware ([the requirements](../requirements.md), [decision \
               0099](../decisions/0099-hardware-requirements-per-image.md)). `atomos doctor`'s \
               summary says the fact on every machine, its row \"Memory encryption\"; \
               `lshardware` will say it once roadmap M24.41 builds its summary.\n\n### When it is \
               raised, and when not\n\nOnly on a fact read where it is authoritative \
               (D-20261224-0220), on every machine of its own:\n\n- **Intel's Total Memory \
               Encryption (TME)** is the firmware's alone to switch on. The processor says it can \
               (CPUID leaf 7, ECX bit 13); the kernel keeps its feature `tme` only where the \
               firmware switched it on and locked it, and otherwise says `x86/tme: not enabled by \
               BIOS` and drops it (Linux 7.3.10, `arch/x86/kernel/cpu/intel.c`:157-184). Judged \
               whatever system runs. **Its bypass is not read**: firmware may switch TME on with \
               its bypass (`TME_ACTIVATE` bit 31), which leaves the system's memory unencrypted; \
               the kernel does not look at that bit, and the register is no file a confined \
               reader reads. TME said on means switched on and locked by the firmware, nothing \
               more.\n- **AMD's Secure Memory Encryption (SME)** is the kernel's to switch on, \
               where the firmware allows it: every image's command line asks for it \
               (`mem_encrypt=on`, [hardening](../modules/hardening.md)), and the kernel keeps its \
               feature `sme` only where it did. It is judged where the image runs -- the \
               installed machine, or the project's installer medium, which starts the image's own \
               UKI; where another system runs, it is said as not judged, naming `atomos doctor \
               --image`.\n- **AMD's Transparent SME (TSME)** is switched on by the firmware alone \
               and hidden from the kernel; the platform security processor says it \
               (`tsme_status`) where its driver reports security. Memory it encrypts is \
               encrypted, whatever else is said. Where SME is not in use and nothing says whether \
               TSME is on, the memory's encryption is not reported -- the kernel's use of SME is \
               known all the same -- and it is said as not judged.\n\nThe kernel's word is read \
               from its CPU modalias, `/sys/devices/system/cpu/modalias`, and believed only where \
               it agrees with the processor's own answer on the features both say; a list that \
               does not is warned of as [`hardware-unread`](hardware-unread.md).\n\n- **Never \
               where the processor cannot encrypt memory.** Then the fact is said, \"none\", and \
               nothing is held: no setting can mend it.\n- **Never in a virtual machine.** Its \
               memory is its host's to encrypt; the reading is the host's and is said once as not \
               judged, never as a warning.",
        matters: "A sleeping or a running machine holds every key -- the vault's among them -- \
                  and its person's open data in memory. A thief who resets the machine into a \
                  program of the thief's own, or takes a memory module out, reads them: the \
                  firmware's clearing of memory at a reset is undone by rewriting the firmware's \
                  settings. Where the processor encrypts memory under a key it makes at each \
                  power-on and never shows, both read ciphertext. The remedy is a person's: a \
                  setting of the firmware's.",
        example: None,
        remedy: "Switch the processor's memory encryption on in the firmware's settings -- \
                 \"Total Memory Encryption\" on Intel's machines; \"Secure Memory Encryption\" \
                 (SMEE) or \"Transparent SME\" (TSME, on some machines \"Memory Guard\") on \
                 AMD's; beside AMD's Raven graphics, for an image with a desktop or a kiosk on \
                 the screen, Transparent SME with SME off, as amdgpu refuses Raven under SME \
                 alone \
                 ([`graphics-refused-by-memory-encryption`](graphics-refused-by-memory-encryption.md)) \
                 -- and run `atomos doctor --image` again. Where the firmware offers no such \
                 setting, acknowledge it with why this machine is right anyway. The \
                 acknowledgement is the machine's configuration's:\n\n```yaml\nacknowledge:\n  - \
                 warning: memory-readable-after-reset\n    because: <why this machine is right \
                 anyway>\n```\n\n`atomos install` writes nothing until the warning is \
                 acknowledged. The build's record carries the acknowledgement, so `atomos doctor` \
                 says it as the installer does.",
    }),
    message_id: None,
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
    explanation: crate::Explanation::Written(&crate::Written {
        says: "Every image's command line asks the kernel to encrypt memory with AMD's Secure \
               Memory Encryption (`mem_encrypt=on`, [hardening](../modules/hardening.md)), which \
               it does where the processor has it and the firmware allows it. The kernel's driver \
               of AMD's GPUs, amdgpu, refuses the Raven family's graphics while it does, and the \
               screen stays on the firmware's picture, without its \
               driver:\n\n```text\nwarning[graphics-refused-by-memory-encryption]: the kernel \
               encrypts memory with AMD's SME, and amdgpu refuses AMD's card 1002:15dd at \
               0000:05:00.0, of AMD's Raven family: the screen stays on the firmware's picture, \
               without its driver -- switch Secure Memory Encryption off and Transparent SME on \
               in the firmware's settings, where it offers TSME: memory stays encrypted, and \
               amdgpu takes the graphics; where it does not, SME off leaves memory unencrypted \
               (memory-readable-after-reset); or acknowledge it\n```\n\nIt is raised where the \
               machine's hardware is known: by `atomos install` before it writes anything, and by \
               `atomos doctor --image` -- never by a build, which knows no machine's hardware \
               ([decision 0099](../decisions/0099-hardware-requirements-per-image.md)).\n\n### \
               When it is raised, and when not\n\n- **Where the kernel encrypts memory with SME** \
               -- it keeps its feature `sme` in its CPU modalias, corroborated by the processor's \
               answer: the kernel's use of SME, a fact of its own beside \
               [`memory-readable-after-reset`](memory-readable-after-reset.md)'s -- **and a \
               graphics card is of the Raven family**: a PCI function of the display class whose \
               identifiers amdgpu's table marks `CHIP_RAVEN`, `1002:15dd` and `1002:15d8` (Linux \
               7.3.10, `drivers/gpu/drm/amd/amdgpu/amdgpu_drv.c`:2094-2095). The driver's own \
               words: \"SME is not compatible with RAVEN\" (`amdgpu_drv.c`:2419-2428), as Raven's \
               display needs a one-to-one IOMMU mapping and SME an indirect one. The driver asks \
               `cc_platform_has(CC_ATTR_MEM_ENCRYPT)`, which is the kernel's SME mask alone \
               (`arch/x86/coco/core.c`:78-79): TSME, which the firmware switches on unseen by the \
               kernel, sets no mask, and the driver takes the GPU under it.\n- **Not judged where \
               another system runs** and the processor has SME, or where the kernel's use of SME \
               is not known, and a Raven is there: said once, neutrally, naming `atomos doctor \
               --image`, which judges it on the image.\n- **Never** where memory is not encrypted \
               by SME -- Intel's TME, AMD's TSME alone, no encryption -- nor in a virtual \
               machine, whose kernel never switches SME on.\n- **Never for an image that carries \
               no session on the machine's own screen** -- no `desktop:`, and no kiosk on a \
               graphical display, as the capability `graphics` is asked: nothing of it draws on \
               the card, and its console, all such an image shows, works on the firmware's \
               picture.",
        matters: "The machine works, but its GPU does not: no acceleration, no change of \
                  resolution, no second screen. A person decides whether memory encrypted is \
                  worth that on this machine.",
        example: None,
        remedy: "Where the firmware offers Transparent SME (on some machines \"Memory Guard\"), \
                 switch Secure Memory Encryption off and Transparent SME on: memory stays \
                 encrypted, by the firmware, and the driver takes the GPU. Where it does not, \
                 switching SME off gives the driver its GPU and leaves memory unencrypted -- \
                 which [`memory-readable-after-reset`](memory-readable-after-reset.md) holds in \
                 turn. Or acknowledge this finding, keeping memory encrypted and the screen on \
                 the firmware's picture. The acknowledgement is the machine's \
                 configuration's:\n\n```yaml\nacknowledge:\n  - warning: \
                 graphics-refused-by-memory-encryption\n    because: <why this machine is right \
                 anyway>\n```\n\n`atomos install` writes nothing until the warning is \
                 acknowledged. The build's record carries the acknowledgement, so `atomos doctor` \
                 says it as the installer does.",
    }),
    message_id: None,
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
    explanation: crate::Explanation::Written(&crate::Written {
        says: "A device of a function the configuration uses -- Wi-Fi, a screen, sound, a camera \
               or Bluetooth -- that no driver of the image's takes, where no other device of its \
               function works. It names the device as a person finds it -- its kind, its maker's \
               and model's identifiers, and where it sits -- and what does not work because of \
               it:\n\n```text\nwarning[device-without-driver]: the image has no driver for the \
               Wi-Fi controller 14c3:0616 at PCI 0000:03:00.0: no module of its kernel matches \
               it, so Wi-Fi does not work on this machine -- a limit of the kernel's support for \
               the hardware, not of this machine\n```\n\nIt is raised where the machine's \
               hardware is known and the image runs: by `atomos install` on the image's own \
               medium, before it writes anything -- every image contains Setup, which runs the \
               image it installs, so whether the image drives a device is answered by looking -- \
               and by `atomos doctor --image` on the machine once it runs the image. Where \
               another system runs, its drivers are not the image's: the devices' drivers are \
               then said once as not judged, naming what judges them ([the \
               requirements](../requirements.md), [decision \
               0099](../decisions/0099-hardware-requirements-per-image.md)).\n\n### When it is \
               raised, and when not\n\nOnly on facts read where they are authoritative \
               (D-20261224-0220; the study hardwarefitness, sections 3.3 and 4.2). A device is \
               without a driver only where no driver is bound to it, **and** no module of the \
               running kernel's matches its `modalias` -- neither one of `modules.alias` nor one \
               built in --, **and** a PCI function is not powered off (`D3cold`, or a revision of \
               `0xff`), **and** a USB interface is not held by [decision \
               0310](../decisions/0310-new-hardware-at-a-locked-machine-gets-no-driver.md) \
               (`authorized` 0). A module that matches and did not bind is no such device: the \
               probe has its reason, and a guess from the kernel's log is no fact. No line of the \
               log is read at all: a firmware the driver failed to load is no broken device -- on \
               the test laptop `iwlwifi` logs three such lines for a file only its debugging asks \
               for, and works.\n\nA device is classified by the class it says it is: a PCI \
               function by its class code, a USB interface by its interface class. What the \
               configuration uses is derived from what it contains, as the firmware it carries is \
               (Q-466): a screen, sound and a camera where a person's session is, a screen where \
               a kiosk is, and each hardware category it names -- Wi-Fi by its category, which a \
               wireless network joined needs, and Bluetooth only by its category. Never \
               raised:\n\n- for a function the configuration does not use -- a Wi-Fi card in a \
               machine on a wire, a graphics card in a machine nobody sits at;\n- where another \
               device of the function works: a second display function behind a bound one, a \
               hybrid laptop's second graphics processor;\n- for a board management controller's \
               VGA (ASPEED, Matrox's G200 of servers): it draws the controller's remote console, \
               nobody's screen;\n- for what is driven from user space and has no kernel driver: a \
               fingerprint reader, a smart card's reader; nor for bridges, SMBus, signal \
               processing, encryption, system peripherals or instrumentation, which every machine \
               has unbound;\n- for a storage or an Ethernet controller: the disks and the sockets \
               are the minimum's. Where the disks the image needs are not all seen, \
               [`below-image-minimum`](below-image-minimum.md) refuses the machine and names the \
               controller without a driver as the likely reason; a socket the settings name by \
               its PCI slot whose controller has no driver is short of the minimum's ports, since \
               the network bound to it cannot come up;\n- for a USB interface of the vendor's own \
               class, as most USB Wi-Fi sticks say they are: nothing classifies it yet, and it is \
               missed rather than misnamed.",
        matters: "What the device does, does not work on this machine: no Wi-Fi, a screen drawn \
                  unaccelerated by the firmware's framebuffer at the resolution the firmware set, \
                  no sound, no camera, no Bluetooth. It is a limit of the kernel's support for \
                  that hardware, not of this machine.",
        example: None,
        remedy: "Use a device the kernel supports -- a Wi-Fi card, a graphics card, a sound or \
                 Bluetooth adapter with an in-tree driver -- or take the device out of use. Where \
                 the machine is right anyway, acknowledge the device, by where it sits -- a PCI \
                 function by its address (`0000:03:00.0`), a USB device by its port path (`1-2`), \
                 whichever of its interfaces say its function -- with why. The acknowledgement is \
                 the machine's configuration's, one a device:\n\n```yaml\nacknowledge:\n  - \
                 warning: device-without-driver\n    subject: 0000:03:00.0\n    because: <why \
                 this machine is right anyway>\n```\n\n`atomos install` writes nothing until each \
                 such device is acknowledged. The build's record carries the acknowledgements, so \
                 `atomos doctor` says them as the installer does.",
    }),
    message_id: None,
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
            assert!(entry.check().is_none() && entry.message_id.is_none());
        }
    }
}

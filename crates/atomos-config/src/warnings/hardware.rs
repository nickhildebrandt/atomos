// SPDX-License-Identifier: Apache-2.0

//! The entries of the catalogue of findings about the hardware: a machine below
//! what its image needs or recommends -- each with the text of its page: what a
//! finding of it says, why it matters and what to do ([`super`]).

entries! {
    HARDWARE;

    /// A machine below its image's minimum in one dimension -- memory,
    /// processors, a capability, disks, ports (decision 0099): the
    /// installer and every update refuse it, and `atomos doctor` says each
    /// shortfall.
    BELOW_IMAGE_MINIMUM = "below-image-minimum", Hardware, Refused, Hardware, None,
        "The machine falls short of its image's minimum",
        says: "The machine has less than its image needs at the minimum in one dimension -- memory, \
               processors, a capability, disks or network ports ([the \
               requirements](../requirements.md), [decision \
               0099](../decisions/0099-hardware-requirements-per-image.md)). `atomos doctor \
               --image` says it once for each shortfall, with what the image needs and what the \
               machine has, and exits with 4:\n\n```text\nerror[below-image-minimum]: memory: \
               2048 MiB at the minimum, and the machine has 1024 MiB\n```\n\nIt is raised where \
               the machine's hardware is known -- `atomos install` before it writes anything, \
               `atomos doctor`, and the machine before an update is written -- never by a build, \
               which knows no machine's hardware.",
        matters: "Below its minimum the image does not run: the processor lacks an instruction its \
                  programs are built for, the memory does not hold what starts, there is no TPM \
                  to seal the vault to. The installer refuses the machine rather than write a \
                  system that cannot start. An update is refused only for a shortfall it adds -- \
                  a new version that needs more than the one the machine runs -- never for one \
                  the running version already proves the machine carries, so that a reader that \
                  misreads can never hold a machine back from the update that fixes the reader.",
        remedy: "Give the machine what the image needs -- more memory, a processor of the level \
                 named, the capability switched on in the firmware's setup where it is there and \
                 off -- or build the image for hardware the machine is, with a smaller minimum. \
                 What falls short of the *recommended* level alone is no error: it is a held \
                 finding of its own, `below-recommended-memory` and its siblings, acknowledged \
                 with a reason.";

    /// Secure Boot off, or in setup mode: the firmware starts whatever it is
    /// given, and nothing holds the machine to atomos's signed images.
    SECURE_BOOT_NOT_ENFORCED = "secure-boot-not-enforced", Hardware, Refused, Hardware, None,
        "Secure Boot does not hold the machine to signed images",
        says: "The machine's firmware has Secure Boot and does not enforce it: it is off, or in \
               setup mode, holding no Platform Key. `atomos doctor` says it, whatever image it is \
               given or none, and exits with 4:\n\n```text\nerror[secure-boot-not-enforced]: \
               Secure Boot is off: the firmware starts whatever it is given, with whatever \
               command line a boot entry hands it, and nothing holds the machine to atomos's \
               signed images -- turn it on in the firmware's setup\n```\n\nOn an installed \
               machine the unit that reads its hardware at every start says it at the highest \
               priority too, and fails, an alarm ([decision \
               0099](../decisions/0099-hardware-requirements-per-image.md)). A firmware without \
               Secure Boot at all is not this error: the image's minimum, which asks for Secure \
               Boot, says that machine is short ([`below-image-minimum`](below-image-minimum.md)).",
        matters: "A machine whose firmware starts anything it is given is not the one atomos runs \
                  on: whoever reaches its disk or its boot entries starts their own system, or \
                  atomos's with a command line of their own, and the vault's seal, the signed \
                  image and the measured boot no longer say what runs. In setup mode anybody may \
                  enrol their own keys. Updates are not refused for it -- that would leave an \
                  exposed machine on an old version as well (the owner, 2026-12-17) -- so it is \
                  said as an error and an alarm instead, never silently.",
        remedy: "Turn Secure Boot on in the firmware's setup. In setup mode, enrol the project's \
                 keys -- `atomos install` says how -- or leave setup mode in the firmware's setup.";

    /// A machine with less memory than its image recommends (the owner's
    /// decision of 2026-12-16).
    BELOW_RECOMMENDED_MEMORY = "below-recommended-memory", Hardware, Held(Medium), Hardware, None,
        "The machine has less memory than its image recommends",
        says: "The machine has less of its memory than the image recommends, saying what the image \
               recommends and what the machine has. It is raised where the machine's hardware is \
               known: by `atomos install` before it writes anything, by `atomos doctor`, and on \
               the machine before an update is written -- never by a build, which knows no \
               machine's hardware ([the requirements](../requirements.md), [decision \
               0099](../decisions/0099-hardware-requirements-per-image.md)).",
        matters: "The machine has the memory its image needs at the minimum and less than it \
                  recommends: it runs, with less room for what grows -- caches, the ARC, the \
                  journal kept in memory before its pool is mounted.\n\nBelow the image's \
                  *minimum* no finding is raised: the installer refuses the machine, and the \
                  machine refuses an update that needs more than the version it runs, as the \
                  image would not run there.",
        remedy: "Give the machine the memory the image recommends, or acknowledge the warning with \
                 why this machine is right anyway -- a load measured to fit, a machine to be \
                 replaced. The acknowledgement is the machine's \
                 configuration's:\n\n```yaml\nacknowledge:\n  - warning: \
                 below-recommended-memory\n    because: <why this machine is right \
                 anyway>\n```\n\n`atomos install` writes nothing until the warning is \
                 acknowledged. The build's record carries the acknowledgement, so `atomos doctor` \
                 says it as the installer does. On the machine, an update below the recommended \
                 level is written all the same and each shortfall said in the journal -- \
                 unacknowledged where the new version raises its recommended level, since the \
                 acknowledgements are those of the configuration the machine was installed from.";

    /// A machine with fewer processors than its image recommends.
    BELOW_RECOMMENDED_PROCESSORS = "below-recommended-processors", Hardware, Held(Low), Hardware, None,
        "The machine has fewer processors than its image recommends",
        says: "The machine has less of its processors than the image recommends, saying what the \
               image recommends and what the machine has. It is raised where the machine's \
               hardware is known: by `atomos install` before it writes anything, by `atomos \
               doctor`, and on the machine before an update is written -- never by a build, which \
               knows no machine's hardware ([the requirements](../requirements.md), [decision \
               0099](../decisions/0099-hardware-requirements-per-image.md)).",
        matters: "The machine has the processors its image needs at the minimum and fewer than it \
                  recommends: it runs, and work that takes a processor for long -- an update's \
                  SHA-256 over its system, an inspection of traffic -- competes with the \
                  machine's services for it.\n\nBelow the image's *minimum* no finding is raised: \
                  the installer refuses the machine, and the machine refuses an update that needs \
                  more than the version it runs, as the image would not run there.",
        remedy: "Give the machine the processors the image recommends, or acknowledge the warning \
                 with why this machine is right anyway. The acknowledgement is the machine's \
                 configuration's:\n\n```yaml\nacknowledge:\n  - warning: \
                 below-recommended-processors\n    because: <why this machine is right \
                 anyway>\n```\n\n`atomos install` writes nothing until the warning is \
                 acknowledged. The build's record carries the acknowledgement, so `atomos doctor` \
                 says it as the installer does. On the machine, an update below the recommended \
                 level is written all the same and each shortfall said in the journal -- \
                 unacknowledged where the new version raises its recommended level, since the \
                 acknowledgements are those of the configuration the machine was installed from.";

    /// A machine without a capability its image recommends.
    BELOW_RECOMMENDED_CAPABILITIES = "below-recommended-capabilities", Hardware, Held(Medium), Hardware, None,
        "The machine lacks a capability its image recommends",
        says: "The machine has less of its capabilities than the image recommends, saying what the \
               image recommends and what the machine has. It is raised where the machine's \
               hardware is known: by `atomos install` before it writes anything, by `atomos \
               doctor`, and on the machine before an update is written -- never by a build, which \
               knows no machine's hardware ([the requirements](../requirements.md), [decision \
               0099](../decisions/0099-hardware-requirements-per-image.md)).",
        matters: "The machine lacks a capability the image recommends and does not need at its \
                  minimum. No image recommends one beyond its minimum yet -- AES-NI with PCLMULQDQ \
                  is every image's minimum, and VT-x or AMD-V and an IOMMU are recommended by an \
                  image that runs virtual machines once that is built (M11.1).\n\nBelow the \
                  image's *minimum* no finding is raised: the installer refuses the machine, and \
                  the machine refuses an update that needs more than the version it runs, as the \
                  image would not run there.",
        remedy: "Use a machine that has it, or acknowledge the warning with why this machine is \
                 right anyway. The acknowledgement is the machine's \
                 configuration's:\n\n```yaml\nacknowledge:\n  - warning: \
                 below-recommended-capabilities\n    because: <why this machine is right \
                 anyway>\n```\n\n`atomos install` writes nothing until the warning is \
                 acknowledged. The build's record carries the acknowledgement, so `atomos doctor` \
                 says it as the installer does. On the machine, an update below the recommended \
                 level is written all the same and each shortfall said in the journal -- \
                 unacknowledged where the new version raises its recommended level, since the \
                 acknowledgements are those of the configuration the machine was installed from.";

    /// A machine with fewer or smaller disks than its image recommends.
    BELOW_RECOMMENDED_DISKS = "below-recommended-disks", Hardware, Held(Medium), Hardware, None,
        "The machine has fewer or smaller disks than its image recommends",
        says: "The machine has less of its disks than the image recommends, saying what the image \
               recommends and what the machine has. It is raised where the machine's hardware is \
               known: by `atomos install` before it writes anything, by `atomos doctor`, and on \
               the machine before an update is written -- never by a build, which knows no \
               machine's hardware ([the requirements](../requirements.md), [decision \
               0099](../decisions/0099-hardware-requirements-per-image.md)).",
        matters: "The machine has the disks its image needs at the minimum, and fewer or smaller \
                  than it recommends.\n\nBelow the image's *minimum* no finding is raised: the \
                  installer refuses the machine, and the machine refuses an update that needs \
                  more than the version it runs, as the image would not run there.",
        remedy: "Give the machine the disks the image recommends, or acknowledge the warning with \
                 why this machine is right anyway. The acknowledgement is the machine's \
                 configuration's:\n\n```yaml\nacknowledge:\n  - warning: \
                 below-recommended-disks\n    because: <why this machine is right \
                 anyway>\n```\n\n`atomos install` writes nothing until the warning is \
                 acknowledged. The build's record carries the acknowledgement, so `atomos doctor` \
                 says it as the installer does. On the machine, an update below the recommended \
                 level is written all the same and each shortfall said in the journal -- \
                 unacknowledged where the new version raises its recommended level, since the \
                 acknowledgements are those of the configuration the machine was installed from.";

    /// A machine with fewer network ports than its image recommends.
    BELOW_RECOMMENDED_PORTS = "below-recommended-ports", Hardware, Held(Low), Hardware, None,
        "The machine has fewer network ports than its image recommends",
        says: "The machine has less of its ports than the image recommends, saying what the image \
               recommends and what the machine has. It is raised where the machine's hardware is \
               known: by `atomos install` before it writes anything, by `atomos doctor`, and on \
               the machine before an update is written -- never by a build, which knows no \
               machine's hardware ([the requirements](../requirements.md), [decision \
               0099](../decisions/0099-hardware-requirements-per-image.md)).",
        matters: "The machine has the wired network ports its image needs at the minimum, and fewer \
                  than it recommends.\n\nBelow the image's *minimum* no finding is raised: the \
                  installer refuses the machine, and the machine refuses an update that needs \
                  more than the version it runs, as the image would not run there.",
        remedy: "Give the machine the ports the image recommends, or acknowledge the warning with \
                 why this machine is right anyway. The acknowledgement is the machine's \
                 configuration's:\n\n```yaml\nacknowledge:\n  - warning: \
                 below-recommended-ports\n    because: <why this machine is right \
                 anyway>\n```\n\n`atomos install` writes nothing until the warning is \
                 acknowledged. The build's record carries the acknowledgement, so `atomos doctor` \
                 says it as the installer does. On the machine, an update below the recommended \
                 level is written all the same and each shortfall said in the journal -- \
                 unacknowledged where the new version raises its recommended level, since the \
                 acknowledgements are those of the configuration the machine was installed from.";

    /// `atomos install` onto disks whose machine is not the one installing
    /// them -- from the build PC onto a disk it carries to the machine, a
    /// file, or `--for-another-machine` -- or whose settings name sockets
    /// this machine does not have: the settings' hardware selection is the
    /// configured machine's and was not detected here (decision 0133).
    HARDWARE_SELECTION_NOT_DETECTED = "hardware-selection-not-detected", Hardware, Operational, Hardware, None,
        "The hardware selection was not detected on the machine that installs it",
        says: "`atomos install` wrote disks for a machine that is not the one it runs on, or whose \
               settings name sockets this machine does not have, and says why: a disk the build \
               PC carries to the machine -- one anybody can take out, a file, or \
               `--for-another-machine` -- and each socket the settings name that is not here. It \
               is raised once, before anything is written ([decision \
               0133](../decisions/0133-the-installer-lays-out-the-disk-s-own-sectors.md)).\n\nIt is \
               never acknowledged: it is about one installation, which nothing in the configuration can answer for.",
        matters: "The settings file is the hardware selection: which socket each network is on, by \
                  its hardware address or its PCI slot, and which disk each pool is made of, by \
                  its serial ([the installer](../planning/the-installer.md)). It is the \
                  configured machine's. Installed on the machine itself, the installer finds each \
                  disk by its serial and holds the machine's hardware to what the image needs \
                  ([decision 0099](../decisions/0099-hardware-requirements-per-image.md)); \
                  installed from the build PC onto a disk it carries to the machine, nothing of \
                  that was detected on the machine that is to run it. A network bound to a socket \
                  the machine does not have does not come up, and a disk that is not the one the \
                  settings name is not the pool's.",
        remedy: "Before the disks go into the machine and it first starts, check on the \
                 machine:\n\n1. that each socket the settings name is there -- the hardware \
                 address on the port, or the PCI slot the card is in -- and is the one cabled to \
                 that network;\n2. that each pool's disk is the one its serial names, in the \
                 machine;\n3. that the machine carries the image: `atomos doctor` on it says so, \
                 and its updates refuse what it cannot carry.\n\nTo have the selection detected \
                 rather than trusted, install on the machine itself. The warning is never \
                 acknowledged: it says what one installation did not check, and goes once the \
                 installation is made where the hardware is.";
}

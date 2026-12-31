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
        says: "The machine has less than its image needs at the minimum in one dimension -- \
               memory, processors, a capability, disks or network ports ([the \
               requirements](../requirements.md), [decision \
               0099](../decisions/0099-hardware-requirements-per-image.md)). `atomos doctor \
               --image` says it once for each shortfall, with what the image needs and what the \
               machine has, and exits with 4:\n\n```text\nerror[below-image-minimum]: memory: \
               2\u{a0}GiB at the minimum, and the machine has 1.0\u{a0}GiB\n```\n\nWhere the \
               disks or the network ports fall short and the running system has no driver for a \
               storage or an Ethernet controller of the machine, the shortfall names the \
               controller as the likely reason: what the kernel does not drive, it does not show \
               (M8.46):\n\n```text\nerror[below-image-minimum]: disks: 2 disks of 30.0 GB, 20.0 \
               GB at the minimum, and the machine has 1 disk of 20.0 GB, and likely more behind \
               the storage controller 1000:0097 at PCI 0000:03:00.0, which the running system has \
               no driver for, so the disks behind it are not seen\n```\n\nA socket a network is \
               bound to by its PCI slot, `pci-0000:04:00.0`, whose Ethernet controller the image \
               has no driver for, is short of the minimum's ports as well: the network bound to \
               it cannot come up. The installer holds the sockets the machine's settings name to \
               it, and `atomos doctor --image` those the configuration names, which the build's \
               record carries (`hardware_configuration.sockets`); either judges them only where \
               the image runs, whose drivers are then the ones read, and says them as not judged \
               where another system runs.\n\nIt is raised where the machine's hardware is known \
               -- `atomos install` before it writes anything, `atomos doctor`, and the machine \
               before an update is written -- never by a build, which knows no machine's hardware.",
        matters: "Below its minimum the image does not run: the processor lacks an instruction its \
                  programs are built for, the memory does not hold what starts, there is no TPM to \
                  seal the vault to. The installer refuses the machine rather than write a system \
                  that cannot start. An update is refused only for a shortfall it adds -- a new \
                  version that needs more than the one the machine runs -- never for one the \
                  running version already proves the machine carries, so that a reader that \
                  misreads can never hold a machine back from the update that fixes the reader.",
        remedy: "Give the machine what the image needs -- more memory, a processor of the level \
                 named, the capability switched on in the firmware settings where it is there and \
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
               Secure Boot is off: the firmware starts whatever it is given, with whatever command \
               line a boot entry hands it, and nothing holds the machine to atomos's signed images \
               -- turn it on in the firmware settings\n```\n\nOn an installed machine the unit that \
               reads its hardware at every start says it at the highest priority too, and fails, \
               an alarm ([decision 0099](../decisions/0099-hardware-requirements-per-image.md)). A \
               firmware without Secure Boot at all is not this error: the image's minimum, which \
               asks for Secure Boot, says that machine is short \
               ([`below-image-minimum`](below-image-minimum.md)).",
        matters: "A machine whose firmware starts anything it is given is not the one atomos runs \
                  on: whoever reaches its disk or its boot entries starts their own system, or \
                  atomos's with a command line of their own, and the vault's seal, the signed \
                  image and the measured boot no longer say what runs. In setup mode anybody may \
                  enrol their own keys. Updates are not refused for it -- that would leave an \
                  exposed machine on an old version as well (the owner, 2026-12-17) -- so it is \
                  said as an error and an alarm instead, never silently.",
        remedy: "Turn Secure Boot on in the firmware settings. In setup mode, enrol the project's \
                 keys -- `atomos install` says how -- or leave setup mode in the firmware settings.";

    /// A disk the settings name that holds anything -- an atomos
    /// installation or anything else atomos recognises -- whose erasure was
    /// not confirmed by the machine's name typed out at the console (roadmap
    /// M8.50): refused, nothing written. Said by atomos Setup, which reaches
    /// no catalogue, by its identifier.
    ERASURE_UNCONFIRMED = atomos_hardware::ERASURE_UNCONFIRMED, Hardware, Refused, Hardware, None,
        "A disk the settings name holds data its erasure was not confirmed for",
        says: "atomos Setup, started from the project's medium by the entry of one machine, reads \
               each disk that machine's settings name before it writes or zeroes anything (roadmap \
               M8.50, [atomos Setup](../modules/setup.md)): by its partition table, its ESP's \
               machine record and the versions there -- each read from the signed `.osrel` of a \
               UKI the running image's signers admit, never from a file's name (roadmap M8.51) -- \
               and each pool member's labels as ZFS writes them, and, on a disk without a table, \
               the signature of any format atomos knows where the format keeps it. A disk is blank \
               only where nothing is found -- no table, no signature, its first and last mebibyte \
               noughts -- and is installed as it always was, and nobody is asked. A disk holds the \
               chosen machine's own installation only where all of it is there: the table's GUID \
               atomos draws from the machine and the disk's serial, an atomos machine ID on its \
               ESP, settings there that name this machine where they name one, at least one UKI \
               there signed by the project's db key, whose certificate the running image carries \
               in `/usr/lib/atomos/secure-boot-db.pem`, and a pool member whose ZFS labels name a \
               pool, none made yet, or a creation cut short; lacking any of them, it is asked for \
               as anything else a disk holds is. `atomos install` asks the same questions through \
               the same code (`atomos_installer::erasure`). A disk that holds anything -- the \
               chosen machine's own installation, another machine's, another system's partitions \
               -- Setup names with its maker, model, size and serial and what it holds, and asks \
               for a word typed out at the console to erase it: the name of the machine found on \
               the disk -- the chosen machine's own name on its own installation, the other \
               machine's name on another's -- or the disk's serial where the disk names no \
               machine. Where the disk holds the chosen machine's own installation Setup says \
               first that the update that keeps the data is the way to bring the machine a \
               version, which Setup does not make yet. Any other answer, Enter alone, or no \
               console to ask on, and Setup ends 1 with nothing written:\n\n```text\nnote: atomos \
               Setup found box installed: /dev/sda (sda: QEMU HARDDISK, 24.0 GiB, serial \
               TEST-DISK-1), the disk TEST-DISK-1 of the pool data, which holds the atomos \
               installation of box (version 20261229t1000z; the pool data, 23.5 GiB)\nnote: The \
               update that keeps box's data and brings it version 20261230t0800z comes first, and \
               atomos Setup does not make it yet, so nothing has been written: to keep box's data, \
               take this medium out and start box from its disks; `atomos publish` brings it this \
               version where box runs a receiver of versions\nnote: Installing box anew instead \
               erases everything on these disks:\nnote: /dev/sda (sda: QEMU HARDDISK, 24.0 GiB, \
               serial TEST-DISK-1), the disk TEST-DISK-1 of the pool data, which holds the atomos \
               installation of box (version 20261229t1000z; the pool data, 23.5 GiB)\nInstalling \
               box anew erases everything on /dev/sda; anything but its name, or Enter alone, \
               writes nothing. atomos Setup waits 30 minutes for it, until 03:45 UTC by this \
               machine's clock; unanswered, nothing is written. Type box to go on:\nerror: nothing \
               has been written: installing box anew erases everything on /dev/sda, which only box \
               typed out confirms, and it was not typed (`erasure-unconfirmed`)\n       Nothing \
               more happens here: hold the power button until the machine turns off.\n```\n\nWhere \
               nobody can be asked -- standard input no terminal -- the error ends `and there is \
               no terminal or console to ask on` instead, and where nobody answered in time, `and \
               nobody answered within 30 minutes`. Setup's unit reads the kernel's console \
               (`StandardInput=tty`, `TTYPath=/dev/console`). Whatever was typed there before the \
               question appeared is thrown away before it is asked, and the question, on the \
               console and in the journal at once, says what Setup waits for and until when -- a \
               time of day in UTC by the machine's clock, and 30 minutes. Unanswered for 30 \
               minutes, the question ends and Setup says so, nothing written; an unattended Setup \
               that finds something on a disk says at once what it waits for and until when. The \
               wait takes nothing from the write, which has its two hours whenever the answer \
               comes. A disk of another machine's installation is named the same way, without the \
               update's line, and asked for that machine's name (`anything but other's name, the \
               machine it holds`); a disk of another system, or one without a table that holds a \
               format's signature or anything at its front or its end (`which holds no partition \
               table but a LUKS volume`), for its serial (`anything but its serial, TEST-DISK-1`). \
               Disks asked for different words are asked one after the other, and every one must \
               be answered before anything is written.\n\nSetup reaches no catalogue, so the \
               finding is said by its identifier at the end of the error, as the installer says a \
               hardware shortfall.",
        matters: "The choice of a machine in the medium's menu chooses what Setup installs, and \
                  the person at the machine may not be the administrator who wrote the medium: a \
                  medium left in a machine that is running, a wrong entry chosen, a serial written \
                  wrong, a disk moved between machines all meet a disk that holds data. A disk's \
                  data is what an installation cannot give back, so erasing it is a choice of its \
                  own, confirmed by a word typed out in full, the same question `atomos install` \
                  asks through the same code. The name is the one found on the disk, not the one \
                  being installed, so that a person who installs `box` every day does not erase \
                  `other` by the habit of typing `box` ([`atomos \
                  install`](../../manual/src/concepts/how-a-machine-is-installed.md#confirmed-by-its-name)). \
                  Enter alone never erases. An installed machine is brought a version by the \
                  update that keeps its data, never by installing it anew.",
        remedy: "To keep the data: take the medium out and start the machine from its disks. \
                 `atomos publish` brings it the version where the machine runs a receiver of \
                 versions -- one whose vault opens at boot \
                 ([updates](../../manual/src/concepts/updates-and-boot-assessment.md)); a machine \
                 atomos Setup installs today runs none, and takes a version with its data kept \
                 only once Setup makes the update that keeps it. To install anew and erase the \
                 disks: start Setup again and type the word each question names in full, at the \
                 machine's own console, before the time the question says.";

    /// A machine with less memory than its image recommends (the owner's
    /// decision of 2026-12-16).
    BELOW_RECOMMENDED_MEMORY = "below-recommended-memory", Hardware, Held(Medium), Hardware, None,
        "The machine has less memory than its image recommends",
        says: "The machine has less of its memory than the image recommends, saying what the image \
               recommends and what the machine has. Where it is raised, why nothing is raised \
               below the image's minimum and what its acknowledgement does are said once for the \
               five findings below the recommendation: [the catalogue's \
               section](README.md#below-the-recommendation).",
        matters: "The machine has the memory its image needs at the minimum and less than it \
                  recommends: it runs, with less room for what grows -- caches, the ARC, the \
                  journal kept in memory before its pool is mounted.",
        remedy: "Give the machine the memory the image recommends, or acknowledge the warning with \
                 why this machine is right anyway -- a load measured to fit, a machine to be \
                 replaced. The acknowledgement is the machine's \
                 configuration's:\n\n```yaml\nacknowledge:\n  - warning: \
                 below-recommended-memory\n    because: <why this machine is right anyway>\n```";

    /// A machine with fewer processors than its image recommends.
    BELOW_RECOMMENDED_PROCESSORS = "below-recommended-processors", Hardware, Held(Low), Hardware, None,
        "The machine has fewer processors than its image recommends",
        says: "The machine has less of its processors than the image recommends, saying what the \
               image recommends and what the machine has. Where it is raised, why nothing is \
               raised below the image's minimum and what its acknowledgement does are said once \
               for the five findings below the recommendation: [the catalogue's \
               section](README.md#below-the-recommendation).",
        matters: "The machine has the processors its image needs at the minimum and fewer than it \
                  recommends: it runs, and work that takes a processor for long -- an update's \
                  SHA-256 over its system, an inspection of traffic -- competes with the machine's \
                  services for it.",
        remedy: "Give the machine the processors the image recommends, or acknowledge the warning \
                 with why this machine is right anyway. The acknowledgement is the machine's \
                 configuration's:\n\n```yaml\nacknowledge:\n  - warning: \
                 below-recommended-processors\n    because: <why this machine is right anyway>\n```";

    /// A machine without a capability its image recommends.
    BELOW_RECOMMENDED_CAPABILITIES = "below-recommended-capabilities", Hardware, Held(Medium), Hardware, None,
        "The machine lacks a capability its image recommends",
        says: "The machine has less of its capabilities than the image recommends, saying what the \
               image recommends and what the machine has. Where it is raised, why nothing is \
               raised below the image's minimum and what its acknowledgement does are said once \
               for the five findings below the recommendation: [the catalogue's \
               section](README.md#below-the-recommendation).",
        matters: "The machine lacks a capability the image recommends and does not need at its \
                  minimum. No image recommends one beyond its minimum yet -- AES-NI with PCLMULQDQ \
                  is every image's minimum, and VT-x or AMD-V and an IOMMU are recommended by an \
                  image that runs virtual machines once that is built (M11.1).",
        remedy: "Use a machine that has it, or acknowledge the warning with why this machine is \
                 right anyway. The acknowledgement is the machine's \
                 configuration's:\n\n```yaml\nacknowledge:\n  - warning: \
                 below-recommended-capabilities\n    because: <why this machine is right \
                 anyway>\n```";

    /// A machine with fewer or smaller disks than its image recommends.
    BELOW_RECOMMENDED_DISKS = "below-recommended-disks", Hardware, Held(Medium), Hardware, None,
        "The machine has fewer or smaller disks than its image recommends",
        says: "The machine has less of its disks than the image recommends, saying what the image \
               recommends and what the machine has. Where it is raised, why nothing is raised \
               below the image's minimum and what its acknowledgement does are said once for the \
               five findings below the recommendation: [the catalogue's \
               section](README.md#below-the-recommendation).",
        matters: "The machine has the disks its image needs at the minimum, and fewer or smaller \
                  than it recommends.",
        remedy: "Give the machine the disks the image recommends, or acknowledge the warning with \
                 why this machine is right anyway. The acknowledgement is the machine's \
                 configuration's:\n\n```yaml\nacknowledge:\n  - warning: \
                 below-recommended-disks\n    because: <why this machine is right anyway>\n```";

    /// A machine with fewer network ports than its image recommends.
    BELOW_RECOMMENDED_PORTS = "below-recommended-ports", Hardware, Held(Low), Hardware, None,
        "The machine has fewer network ports than its image recommends",
        says: "The machine has less of its ports than the image recommends, saying what the image \
               recommends and what the machine has. Where it is raised, why nothing is raised \
               below the image's minimum and what its acknowledgement does are said once for the \
               five findings below the recommendation: [the catalogue's \
               section](README.md#below-the-recommendation).",
        matters: "The machine has the wired network ports its image needs at the minimum, and \
                  fewer than it recommends.",
        remedy: "Give the machine the ports the image recommends, or acknowledge the warning with \
                 why this machine is right anyway. The acknowledgement is the machine's \
                 configuration's:\n\n```yaml\nacknowledge:\n  - warning: \
                 below-recommended-ports\n    because: <why this machine is right anyway>\n```";

    /// A disk of the boot set anybody can take out -- one that carries a
    /// member of a pool whose configuration says `external: true` -- which
    /// `atomos install` and atomos Setup refuse until the configuration
    /// acknowledges that the machine starts from it by design (the storage
    /// design's §3.4): taken out, the machine's start goes with it, and a
    /// copy put in its place is started.
    BOOT_ON_AN_EXTERNAL_DISK = atomos_hardware::EXTERNAL_BOOT, Hardware, Held(Medium), Hardware, None,
        "A copy of the boot region may be on a disk anybody can take out",
        says: "A disk the settings name in `boot` is one anybody can put in or take out -- USB, \
               an MMC or SD card, Thunderbolt, FireWire, a disk the kernel calls removable -- as \
               the machine that installs it finds it. It is raised where the installation knows \
               what carries each disk: by `atomos install` and atomos Setup before they write \
               anything, never by a build, which knows no machine's disks.",
        matters: "The boot set's disks carry the ESP and both slots, which the machine starts \
                  from (Q-508, [decision 0003](../decisions/0003-esp-on-every-pool-disk.md) as \
                  amended, the storage design's \u{a7}3.4). On a disk that can be taken out, two \
                  things are open to whoever stands at the machine:\n\n- **The start carried \
                  away.** The disk is taken out in a second, and the machine does not start \
                  without it -- whatever its other disks hold.\n- **Its ESP written elsewhere.** \
                  The ESP is a disk's own, and nothing signs what it holds beside the UKI -- the \
                  machine's settings, the list of its pools' members: whoever takes the disk out \
                  writes them on any computer and puts it back.\n\nA disk of the boot set that \
                  carries nothing else is never admitted there, acknowledged or not: the \
                  installer refuses it. Only a disk that carries a member of a pool whose \
                  configuration says `external: true` -- a machine whose pool is on a stick or a \
                  card by design, which [`pool-on-external-disks`](pool-on-external-disks.md) \
                  acknowledges -- may carry a copy of the boot region too, where this \
                  acknowledgement says why the machine starts from it.",
        remedy: "Name a disk fixed in the machine in the settings' `boot`. Where the machine \
                 starts from its external pool's disk on purpose -- a mini PC whose only disk is \
                 an SD card -- acknowledge the warning with the \
                 reason:\n\n```yaml\nacknowledge:\n  - warning: boot-on-an-external-disk\n    \
                 because: the mini PC has one disk, an SD card, and stands in a locked \
                 rack\n```\n\nThe image declares the acknowledgement to its installation \
                 (`/usr/lib/atomos/installation`, [the Setup module](../modules/setup.md)), and \
                 the build's record carries its reason with the hardware's.";

    /// A fact of the machine's hardware an image or a rule needed was
    /// there and could not be read, or said what its writer never writes
    /// (decision 0308's `unread`: detected and warned of, never repaired;
    /// D-20261224-0220): judged neither way, and said with its file and
    /// error.
    HARDWARE_UNREAD = "hardware-unread", Hardware, Operational, Hardware, None,
        "A fact of the machine's hardware could not be read",
        says: "A fact of the machine's hardware that its image or one of the hardware's rules \
               needed was there and could not be read, or said what its writer never writes. The \
               finding names each such fact, what needed it, the file and the \
               error:\n\n```text\nwarning[hardware-unread]: the processor's flaws, for \
               processor-vulnerable: could not be read: \
               /sys/devices/system/cpu/vulnerabilities/mds cannot be read: Permission denied (os \
               error 13)\n```\n\nIt is raised where the machine's hardware is read: by `atomos \
               install` before it writes anything, and by `atomos doctor --image`.\n\nIt is never \
               acknowledged: it is about one reading of one machine, which nothing in the \
               configuration can answer for.",
        matters: "A fact that could not be read is not known, so it is judged neither way: it \
                  neither meets what the image needs nor falls short of it, and no rule raises a \
                  finding on it (D-20261224-0220, [decision \
                  0099](../decisions/0099-hardware-requirements-per-image.md)). A failure is \
                  detected and said, never repaired ([decision \
                  0308](../decisions/0308-the-hardware-s-parts-read-from-the-kernel.md)): staying \
                  silent would leave the fact unjudged with nobody knowing why.\n\nA fact that the \
                  platform simply does not report, or that is a virtual machine's host's, is no \
                  failure: it is said once, neutrally, as not judged.",
        remedy: "Read the error. A permission error means the command did not run as root; a file \
                 that says what the kernel never writes points at the kernel or a driver. Run \
                 `atomos doctor --image` again once it is mended, to have the fact judged.";

    /// `atomos install` onto disks whose machine is not the one installing
    /// them -- from the build PC onto a disk it carries to the machine, a
    /// file, or `--for-another-machine` -- or whose settings name sockets
    /// this machine does not have: the settings' hardware selection is the
    /// configured machine's and was not detected here (decision 0133).
    HARDWARE_SELECTION_NOT_DETECTED = "hardware-selection-not-detected", Hardware, Operational, Hardware, None,
        "The hardware selection was not detected on the machine that installs it",
        says: "`atomos install` wrote disks for a machine that is not the one it runs on, or whose \
               settings name sockets this machine does not have, and says why: a disk the build PC \
               carries to the machine -- one anybody can take out, a file, or \
               `--for-another-machine` -- and each socket the settings name that is not here. It \
               is raised once, before anything is written ([decision \
               0133](../decisions/0133-the-installer-lays-out-the-disk-s-own-sectors.md)).\n\nIt \
               is never acknowledged: it is about one installation, which nothing in the \
               configuration can answer for.",
        matters: "The settings file is the hardware selection: which socket each network is on, by \
                  its hardware address or its PCI slot, and which disk each pool is made of, by \
                  its serial ([the installer](../planning/the-installer.md)). It is the configured \
                  machine's. Installed on the machine itself, the installer finds each disk by its \
                  serial and holds the machine's hardware to what the image needs ([decision \
                  0099](../decisions/0099-hardware-requirements-per-image.md)); installed from the \
                  build PC onto a disk it carries to the machine, nothing of that was detected on \
                  the machine that is to run it. A network bound to a socket the machine does not \
                  have does not come up, and a disk that is not the one the settings name is not \
                  the pool's.",
        remedy: "Before the disks go into the machine and it first starts, check on the \
                 machine:\n\n1. that each socket the settings name is there -- the hardware \
                 address on the port, or the PCI slot the card is in -- and is the one cabled to \
                 that network;\n2. that each pool's disk is the one its serial names, in the \
                 machine;\n3. that the machine carries the image: `atomos doctor` on it says so, \
                 and its updates refuse what it cannot carry.\n\nTo have the selection detected \
                 rather than trusted, install on the machine itself. The warning is never \
                 acknowledged: it says what one installation did not check, and goes once the \
                 installation is made where the hardware is.";
    // The entries the hardware's fitness rules raise, each by its entry
    // (`atomos_hardware::fitness::RULES`).
    => beneath: [
        atomos_catalogue::fitness::PROCESSOR_VULNERABLE,
        atomos_catalogue::fitness::MEMORY_READABLE_AFTER_RESET,
        atomos_catalogue::fitness::GRAPHICS_REFUSED_BY_MEMORY_ENCRYPTION,
        atomos_catalogue::fitness::DEVICE_WITHOUT_DRIVER,
    ];
}

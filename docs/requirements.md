# What a machine needs

atomos runs on exactly one machine type ([decision
0063](decisions/0063-one-machine-type.md), Q-405). A machine that lacks any
of the following does not run atomos; there is no fallback and no second
boot path.

| Requirement | What it means |
| --- | --- |
| **An x86-64 PC of x86-64-v3 or later** | One processor architecture, as Debian's `amd64`, at the level x86-64-v3 at least -- AVX2 among it: Intel's Haswell of 2013 and later, AMD's Excavator of 2015 and its Zen. The owner made it the processor baseline of the whole of atomos on 2026-12-20 ([Q-600](QUESTIONS.md#settled)) and again, for everything atomos builds and with nothing older supported, on 2026-12-23 ([Q-647](QUESTIONS.md#settled), [decision 0301](decisions/0301-x86-64-v3-the-processor-baseline.md)): atomos's own programs are built for it, `atomos` and its installer refuse a processor below it in one sentence before anything is written -- where a hypervisor presents a processor below the level on hardware that has it; on a processor that itself lacks the level, every program of atomos ends at an illegal instruction before its first line, and a machine's kernel stops at its init, without a word of atomos's, and the manual says which processors are needed (the owner, 2026-12-23 08:09, D-20261223-0809-7; [decision 0301](decisions/0301-x86-64-v3-the-processor-baseline.md), note of 2026-12-23) -- and every image's requirements name it as their minimum (below). **What that leaves out:** many machines with a TPM 2.0 but no AVX2 -- Intel's Atom-class Pentium and Celeron up to Jasper Lake (the Celeron N5105 of 2021, whose product page lists SSE4.2 and no AVX2), fanless mini PCs and small router boxes among them, and the desktop's Core-based Pentium Gold and Celeron up to Comet Lake (the Pentium Gold G6400 of 2020: SSE4.1 and SSE4.2 only), and AMD's low-power Jaguar and Puma cores of its embedded G-series (the GX-412TC of the PC Engines APU2 router boards). The small boxes sold since 2023, on the Intel Processor N100 (Alder Lake-N) and its kin, have AVX2 and run atomos, as do Intel's Pentium and Celeron from Tiger Lake (late 2020) and AMD's Excavator and Zen designs. A processor is held to every feature of the level, not to AVX2 alone |
| **UEFI** | The firmware starts the signed UKI; no legacy BIOS boot, no network boot (Q-404) |
| **Secure Boot under the project's keys** | Each machine has its Secure Boot db key, which `atomos init` makes for the first machine and `atomos key create secure-boot-db --machine <name>` for another, and the firmware enrols the project's keys; a machine whose firmware takes no key of the operator's is not supported (Q-323, Q-343) |
| **TPM 2.0** | The vault, device identity and attestation root in it; a virtual machine's vTPM qualifies, and QEMU gets one through swtpm (Q-343) |
| **Every boot disk at least 20 GB** | 18.8 GB is fixed for the system, its partition table and alignment with it -- an ESP of 1.1 GB and two slots of 8.6 GB with 268 MB of verity each ([decision 0061](decisions/0061-the-system-on-partitions-of-its-own.md)) -- and the rest is for data; a disk's size is said in decimal units, as disks are sold (CONTRIBUTING §5d rule 55). Several boot disks carry identical copies, for parity and availability. The first pool's partition keeps what the machine reserves there (Q-287) -- the journal's tenth of the pool, at most 4.3 GB, a bound of atomos's standard that no field sets since `journal.size` was removed ([Q-518](QUESTIONS.md#settled), [decision 0100](decisions/0100-no-implicit-choices.md)), the runtime vault's 67 MB and each service's state place -- and `atomos install` refuses a disk that cannot |
| **Every boot disk of 512-byte or 4096-byte logical sectors** | The installer lays a disk out in the logical sectors the disk answers in, 512 bytes or 4096 (4Kn): its partition table counted in them and its ESP's FAT built in them, from one path ([decision 0133](decisions/0133-the-installer-lays-out-the-disk-s-own-sectors.md)). A device says its sectors itself (`BLKSSZGET`); a disk that is a file is laid out in 512 unless `--sector-size 4096` says the disk it stands for has native 4096-byte sectors. A disk of other sectors, or one whose sectors the kernel does not say, is refused before a byte. A virtual machine's disk is laid out in 512, as a hypervisor presents one unless it is told otherwise, or in 4096 where `--sector-size 4096` says its hypervisor is told to present them ([decision 0141](decisions/0141-a-virtual-machine-s-disk-is-the-installer-s.md)) |

Storage is ZFS, where the machine's configuration declares a pool
([decision 0054](decisions/0054-zfs-the-one-filesystem.md)). A virtual
machine is the same PC, delivered as the one raw disk image the installer
writes for every hypervisor (the `vm` target, Q-427); the installation medium is a boot disk like any
other, and so 20 GB at least as well.

## What one machine's image needs

Beyond the machine type, each image needs what its configuration asks of
the hardware: the **memory** to boot and run, the **processors**, the
**capabilities** of the processor and the platform -- x86-64-v3, AES-NI
with PCLMULQDQ, VT-x or AMD-V and an IOMMU, TPM 2.0, UEFI, Secure Boot,
and for a desktop or a kiosk on a screen a graphics card other than
NVIDIA's ([decision 0407](decisions/0407-no-nvidia-graphics-in-atomos-1-0.md)) --
the **disks**, how many and how large, and the **network ports**. The build
derives them, at a minimum and a recommended level, and shows both in its
summary; they are recorded beside the image and signed into every update's
manifest ([decision 0099](decisions/0099-hardware-requirements-per-image.md)).
Each is held to the machine with one comparison, in three places:

- **the installer**, before it writes anything, holds the machine the
  disks are for -- this one only where every disk is a device fixed in it;
  a disk that is a file, one anybody can take out, or
  `--for-another-machine` leave it to the machine's updates and `atomos
  doctor`. Below the minimum it refuses the machine; below the recommended
  level it refuses where the risk analysis requires the warning
  acknowledged (`acknowledge:`, the warnings `below-recommended-*`) and
  the configuration does not;
- **every update**, on the machine, before the version is written: a
  version that needs more than the machine has -- beyond what the version
  it runs needs, which it carries -- is refused, said in the journal and
  counted as every refusal is, and the running version stays;
- **`atomos doctor --image <uki>`**, on the machine, which says each
  dimension's shortfall ([the command line](../manual/src/concepts/how-a-machine-is-installed.md#what-atomos-doctor-checks)).

The machine's own hardware is read from its kernel and its processor: the
memory blocks online in `/sys/devices/system/memory` -- what the firmware
hands over, as QEMU's `-m` and the installed modules say it, not
`MemTotal`, which the kernel's own share is taken from --, the processors
online, the processor's capabilities by CPUID, whether the kernel
registered `kvm`, the IOMMU groups, the TPM's version, Secure Boot's state
from the firmware's `SecureBoot` and `SetupMode` variables, the disks in
`/sys/block` that are a device's and are not carried by what anybody takes
out, and the wired Ethernet ports in `/sys/class/net`. On an installed
machine, Secure Boot off or in setup mode is said at the highest priority,
at every start and by `atomos doctor`; it refuses no update. Without it,
whatever starts the image may hand the kernel a command line of its own,
which `atomos-init` refuses only as long as the image itself is the
project's ([decision 0102](decisions/0102-the-image-s-own-command-line.md)).

<!-- @generated by `cargo xtask build generated requirements` from atomos_config::requirements::CONTRIBUTORS and atomos_hardware::fitness::RULES, from here to the end; never edited by hand. -->

## What each part of a machine needs

Every build derives what its image needs of a machine from the machine's configuration and from what it built, records it beside the image and signs it into every update's manifest: a **minimum**, below which the installer refuses the machine before it writes anything and the machine refuses an update that asks more than the version it runs, and a **recommended** level, below which each dimension is a finding (`below-recommended-*`) the installer holds the machine to until the machine's file acknowledges it (decision 0154). Each part below adds to it, by its measured or derived need; a part not built yet adds nothing, and names the roadmap row that brings it. A measured need is a part's peak in the acceptance runs with a quarter to spare, in whole mebibytes (measurement 0193's margin), which every one of those runs holds the part to; parts add up, but for those that peak in phases of their own that never meet -- a machine's start and a push -- of which the phase that needs more counts. A floor, below, is what a machine carrying something is held to at least, whatever its parts add.

| Part | What it adds, and where each number comes from | Known |
| --- | --- | --- |
| the system | Memory: the boot image three times at the boot's peak -- the firmware's copy, the stub's copy of its initrd, the archive the kernel unpacks -- derived (Q-289), and the rest of the machine beside the parts below -- the kernel and what it keeps for itself, systemd and every unit no part below counts -- measured in the acceptance runs as the memory given less what is available and what those parts held (measurement 0240), and what it holds of the memory -- a 39th of it, and 142 MiB more for memory above 4 GiB, counted from 2 GiB on because a machine's firmware may put memory above 4 GiB from there, not from QEMU's 2.75 GiB alone, which the kernel keeps for it (measurement 0240, amended 2026-12-25); in quarters of a gibibyte, with every part below. One processor, measured for the configurations `atomos test` boots. x86-64-v3, which everything atomos compiles assumes (CONTRIBUTING §5); AES-NI with PCLMULQDQ, as a table-driven AES -- the kernel's `aes-generic`, OpenZFS's own -- leaks its key through the cache's timing, and every x86-64-v3 processor known has both; TPM 2.0, UEFI and Secure Boot, which every device needs (Q-343, decision 0063). Nothing recommended beyond it until a measurement shows a cost | yes |
| a session on the screen | Graphics atomos 1.0 draws on -- a card other than NVIDIA's, or the firmware's framebuffer, drawn in software, where the machine has no card at all -- on a machine with a desktop or a kiosk on a graphical display: atomos 1.0 supports no NVIDIA graphics (decision 0407), so a machine with at least one graphics card, every one of them NVIDIA's, is refused before anything is written, its cards named | yes |
| storage | Disks, derived exactly, each by its role (decisions 0003, 0061 and 0099 as amended 2026-12-20): the boot set's disks -- two, the standard, or as `boot.disks` writes -- each hold the partition table, the ESP and both slots, and the room of the pool's member they carry, never less than 20 GB (Q-405, decision 0063); every other member of a pool is a data-only disk of its member's room and the tables alone; a member's room is its least -- the journal's, the device vault's and the services' state reserved on the state pool's (Q-287) -- rounded up to a gibibyte, and the gibibyte the installer keeps below every disk's room (roadmap M19.31); a virtual machine's one disk carrying a member of each pool, laid out by the installer at that size, sparse | yes |
| networks | Network ports, derived exactly: each socket the configuration names, a bond's each, and one where a wired network's socket is the settings' alone | yes |
| the services of the networks it serves | Memory: Unbound's on a machine that forwards or serves names, Kea's for each network it hands addresses out on, and what names the clients that hold a lease; each one's peak in the acceptance runs (measurement 0240) | yes |
| the packet filter | Memory: nftables' on every machine, loading the ruleset and the feeds' sets, which the kernel counts to it; the XDP ingress program's and its assessment's on a machine with a network, and its attachment's for each network; what tells it the clients that hold a lease, where it limits DHCP; and the threat feeds' fetcher on a machine that fetches a feed, with what loads its zones into the resolver and its sets into the packet filter; each one's peak in the acceptance runs (measurement 0240) | yes |
| ZFS | Memory, on a machine with a pool: the ARC's floor, which OpenZFS keeps of the whole whatever else runs -- a 32nd of it, 32 MiB at the least (`arc_c_min`), derived; and the event daemon's and each pool's creation and import, each one's peak in the acceptance runs (measurement 0240) | yes |
| the journal, the vault and the updater | Memory: journald's on every machine; the keyring's where a vault opens at its start, of it the key derivation's 128 MiB, which every vault atomos makes asks for, exact; the updater's where a project publishes versions -- the TPM's minimum read and raised, the hardware read, the fallback for a boot that hangs; and a push's where administrators push them -- a version received, the clocks read, rebooted into and reported -- and the writer's of a slot, one at a time, with the image's UKI, which it holds whole to read the command line of the bytes it verified, exact; each one's peak in the acceptance runs (measurement 0240). The keyring peaks at the start and a push after it, so the more of the two counts, not both | yes |
| the IDS | Suricata's memory and processors, per network it watches: measured on the router's hardware when it is built | not built yet: roadmap M5.58 |
| containers | k3s itself, before anyone's applications, on a member of a site's cluster: its control plane and etcd as measured -- the highest peak of k3s's unit, the founder's at its first start, in a cluster of three `atomos test` boots, each member asked every claim and one of them taken away and back -- with a quarter beside it, and two processors, k3s's own least for a server (measurement 0136); two gibibytes and four processors recommended, for the workloads a cluster runs, which no measurement has read yet | yes |
| virtual machines | VT-x or AMD-V and an IOMMU the kernel uses at the minimum, and each guest's memory and processors: KubeVirt in k3s | not built yet: roadmap M11.1 |
| monitoring | VictoriaMetrics', VictoriaLogs' and Grafana's memory, by what they keep: measured when they are built | not built yet: roadmap M7.6 |

## What a machine is held to at least

A floor is raised to, never added to: a machine it applies to has at least this in each dimension it names, its system's share among it, from the day the floor is written.

| Floor | What it holds a machine to, and why |
| --- | --- |
| the Management Plane | The machine the project's plane runs on (`plane`): 16 GiB of memory and a local NVMe disk, on PCI Express, of 256 GB or more, the owner's floor of 2026-12-17 (Q-513) -- a router that runs the plane held to it as any machine (Q-622) -- from the estimate of the plane, k3s, its build and Suricata on three networks, until roadmap M9.57 measures it; below it, the plane runs on another machine |
| the machine's own beside its workload | Memory: the least memory on which what the machine holds of its own while it runs -- the rest of the machine and every part above that peaks while it runs, as measured, with the shares of the memory they keep -- the workload's swap, held whole in compressed memory where what the workload swaps does not compress, and the floors and protections the image's other slices keep leave the workload a bound, and one that holds what its workload declares it needs -- k3s on a member of a site's cluster, as measured (measurement 0136) -- by the rule `atomos-init` bounds the workload by at every start (decision 0152 §5 as amended 2026-12-27): below it, the machine's own and its workload together would hold more than the memory, and the kernel's killer, which weighs a process and not its slice, would take the base's services for a workload that filled its bound. Every image is held so to a bound at all; a workload that declares what it needs holds the machine to more, the floor a test boots it on |

## What is judged beyond the requirements

Wherever a machine's hardware is known -- `atomos install` before it writes, `atomos doctor` -- it is judged by the rules below as well. A rule raises a finding only where it applies to the image, cites its source, and every fact it reads is known: read where it is authoritative. A fact that is not reported, or is a virtual machine's host's, is judged neither way and said once, neutrally, as not judged -- only where a rule that applies needed it; one that could not be read is judged neither way and warned of, as `hardware-unread`.

| Finding | When it applies | What is read, and how sure | Source | Effect |
| --- | --- | --- | --- | --- |
| `processor-vulnerable` | every image: whatever the configuration, the machine runs programs and services that must not read each other's data | each flaw's line the running kernel writes in `/sys/devices/system/cpu/vulnerabilities`; known on a machine of its own, the host's in a virtual machine (any sign of a hypervisor: the processor's bit, the kernel's `/sys/hypervisor`, Hyper-V's bus, the firmware's name), not reported where the kernel lists none or was started with `mitigations=off`, unread where a flaw is said `Vulnerable` and the command line that would say so is not there to read. A flaw the kernel says lacks microcode is the microcode's that runs now: on an image that carries none, a virtual machine's, it is its host's, which loads the microcode; on one that carries it, judged like any other where the image runs -- the running system's `IMAGE_ID` and `IMAGE_VERSION` are the build's, so its early microcode is loaded -- and not reported where another system runs, or one whose identity is not known | the Linux kernel's ABI, `Documentation/ABI/testing/sysfs-devices-system-cpu`, v6.12, `/sys/devices/system/cpu/vulnerabilities`: "Vulnerable" CPU is affected and no mitigation in effect | held until acknowledged |
| `memory-readable-after-reset` | every image: every machine of its own holds the vault's keys and its person's open data in memory | the processor's own answer whether it can encrypt memory (CPUID: Intel's TME, AMD's SME), the kernel's word whether it does (the features it keeps, in `/sys/devices/system/cpu/modalias`, corroborated by the processor's answer) and the platform security processor's on AMD's TSME (`tsme_status`); known on a machine of its own, the host's in a virtual machine. Intel's TME is the firmware's to switch on: off is judged whatever system runs, on only where the image runs, as an older kernel keeps its feature whatever the firmware did; on means switched on and locked by the firmware, as the kernel reads `TME_ACTIVATE` -- its bypass (bit 31), which leaves the system's memory unencrypted, neither the kernel nor a confined reader reads. AMD's SME is asked for by the image's command line (`mem_encrypt=on`): judged where the image runs, not judged where another system does; not reported where it is not in use and nothing says whether the firmware's TSME encrypts memory. Where AMD's Raven graphics are listed and the image carries a session on the screen, the remedy is TSME, which amdgpu does not refuse. A processor that cannot encrypt memory is the plain fact, no finding | the Linux kernel, v7.3.10, `arch/x86/kernel/cpu/intel.c`:164-166, `detect_tme_early`: x86/tme: not enabled by BIOS | held until acknowledged |
| `graphics-refused-by-memory-encryption` | an image that carries a session on the machine's own screen -- `desktop:`, or a kiosk on a graphical display -- what the capability `graphics` is required by: every image's command line asks for AMD's SME (`mem_encrypt=on`), and where nothing draws on a graphics card its driver's refusal leaves the console on the firmware's picture | the graphics cards, each PCI function of the display class by its identifiers (decision 0407's reader), against amdgpu's `CHIP_RAVEN` (`1002:15dd`, `1002:15d8`), and the kernel's use of AMD's SME, the fact of its own amdgpu reads (`cc_platform_has`: the kernel's SME mask, never TSME's), from the features the kernel keeps in `/sys/devices/system/cpu/modalias`, corroborated by the processor's answer: raised where the kernel uses SME; where it does not and another system runs, or its use is not known, a Raven card is said as not judged | the Linux kernel, v7.3.10, `drivers/gpu/drm/amd/amdgpu/amdgpu_drv.c`:2419-2428, `amdgpu_pci_probe`: SME is not compatible with RAVEN | held until acknowledged |

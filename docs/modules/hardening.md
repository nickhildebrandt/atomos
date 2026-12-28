# hardening

## Summary

The kernel settings every image gets, the one the role decides, and the kernel
modules no atomos machine may load. One file on every machine,
`/etc/sysctl.d/90-atomos.conf`, and udisks's
`/etc/udisks2/mount_options.conf` where `packages` name `udisks2`
([UDF, read-only](#udf-read-only)); atomos's crash handler and its own
account ([a crash keeps no core](#a-crash-keeps-no-core-and-is-said-without-its-secrets));
the links that switch off the generators of systemd's no machine runs
([below](#the-generators-atomos-switches-off)); and the kernel's command
line, which the UKI carries ([below](#the-kernels-command-line)). There is no block
for this in the configuration and there will not be one —
[§12](../../CONTRIBUTING.md#12-the-hardening-maxim) says hardening is the
default and not switchable — so every image gets one `hardening` step, and the
configuration decides three things about it, none by a field of its own.

It also writes, on every image, the units of the USB admission service,
`atomos-hotplug` ([below](#the-usb-admission-service), decision 0310), which
start only where the kernel's line holds new USB devices -- on no image that
ships yet.

Every setting here is a promise the derived expectations already make. That is
the order this project works in: the claim exists, and this module is what
makes it true. The claims read each setting back as the kernel holds it,
under `/proc/sys`, by the test daemon itself (`kernel-setting`,
[testd](../boot/testd.md)), and the daemon breaks each by writing another
value there: no image carries a program for a test's sake, and none carries
`procps` for `sysctl`, which `systemd-sysctl` makes unnecessary at run time.
A machine with none of procps's other dependents carries none: its whole
build is `tests/hardening_built.rs`'s (network). Where another package
depends on `procps` -- Debian's `openssh-server`, `ucf`, `dconf-service` and
`cups-daemon` do -- that package brings it, and says why in its own
dependencies, until atomos builds its own (roadmap M24.19).

## Parameters

None. Nothing in the configuration addresses this module.

The configuration decides three things, **none by a field of its own**.
Whether the machine forwards packets: a machine with at least one network of
`role: provider` runs a network of its own and is a router, so it forwards, and
so does a member of a cluster, which forwards between its pods, the pods' tunnel
and the cluster's network ([decision 0148](../decisions/0148-k3s-the-cluster-of-a-site.md));
a machine whose networks are all `consumer` networks — or that has none — and
that runs no pods does not, because a consumer-only machine that forwards is a
router nobody asked for ([networks](networks.md)). The step's name says which: `Harden kernel settings`,
or `Harden kernel settings, and enable IP forwarding`.

What the kubelet holds the kernel to, on a member of a cluster (decision 0148):
memory overcommitted, as a container's runtime expects; the OOM killer, never a
panic, for a container out of memory; an oops a panic; and room in root's
keyring for a key each container's runtime asks — set beside every machine's
settings, because the kubelet is not let change them itself
(`protect-kernel-defaults`, CIS Kubernetes 4.2.6).

And whether udisks's mount options are laid: where `packages` name `udisks2`,
their one reader, and nowhere else ([UDF, read-only](#udf-read-only)).

### The kernel settings

Written as `key = value`, after the distribution's own files, which is where a
system's own answer belongs:

| Setting | Value | Why | Claimed |
| --- | --- | --- | --- |
| `net.ipv4.tcp_syncookies` | `1` | Somebody flooding half-open connections does not get to fill the table | yes |
| `net.ipv4.conf.all.rp_filter`, `.default.rp_filter` | `0` | Off: the firewall's early chain drops a packet claiming to come from a direction it could not have come from, by the same lookup, once ([below](#hardening)) | both |
| `net.ipv4.conf.all.arp_filter`, `.default.arp_filter` | `1` | The same reasoning, for ARP | both |
| `net.ipv4.conf.*.accept_redirects` | `0` | A redirect is being told where to send traffic by somebody who does not get to decide that. On **every** interface, not `all` and `default` alone: on a machine that does not forward the kernel takes one when `all` *or* the interface says so, and an interface that exists when the file is read — `lo`, the network card — was made with the kernel's own `1`, which `default` does not reach. `*` is every one systemd-sysctl finds, `default` among them, so those made later start at `0` too | `all`, and every interface |
| `net.ipv4.conf.*.send_redirects` | `0` | The same, the other way — sent when `all` or the interface says so, router or not | `all`, and every interface |
| `net.ipv4.conf.all.accept_source_route`, `.default.accept_source_route` | `0` | Source routing lets the sender pick the path, which is a way around every rule that depends on where a packet arrived | `all` |
| `net.ipv4.conf.all.log_martians` | `1` | Impossible addresses are the first sign of something misconfigured or somebody probing | yes |
| `kernel.randomize_va_space` | `2` | Costs nothing | yes |
| `kernel.kptr_restrict` | `2` | Costs nothing | yes |
| `kernel.dmesg_restrict` | `1` | Costs nothing | yes |
| `net.ipv6.conf.all.disable_ipv6`, `.default.disable_ipv6` | `1` | IPv6 is not partially supported: it is off, and "off" is checkable | both |
| `net.ipv4.conf.*.secure_redirects` | `0` | A redirect from a gateway the machine already uses is still somebody else deciding where traffic goes (CIS 3.3) | every interface |
| `net.ipv4.conf.default.log_martians` | `1` | And on an interface made later | yes |
| `net.ipv4.icmp_echo_ignore_broadcasts`, `icmp_ignore_bogus_error_responses` | `1` | The kernel's own defaults, said so that they are checked | both |
| `kernel.yama.ptrace_scope` | `2` | Only a process with the right to may trace another: a service that is taken over cannot read the next one's memory (CIS 1.5, KSPP) | yes |
| `kernel.core_pattern` | `\|/usr/lib/atomos/atomos-crash-handler %P %I %s %u %F 641 641` | Every crash is handed through a pipe to atomos's crash handler, which says it in the journal without the program's memory, environment, arguments or files; never written to a file, whatever a process's limit for a core says ([a crash keeps no core](#a-crash-keeps-no-core-and-is-said-without-its-secrets)) | yes |
| `kernel.core_pipe_limit` | `16` | The kernel holds each crashed process until the handler has read it and ended, sixteen at once: with the kernel's `0` the process could end, and its number go to another, while the handler still reads it | yes |
| `fs.suid_dumpable` | `0` | Of a program that changed its user, the kernel hands nothing to anybody, not even the handler | yes |
| `debug.exception-trace` | `0` | The kernel's own line of a crash by a fault (`segfault at ... Code: ...`) is not written: it shows bytes of the program's memory around the instruction and the name the program gave its thread, which may be a document's. The handler says the crash instead | yes |
| `dev.tty.ldisc_autoload` | `0` | No line discipline loaded because an account asked for one (KSPP) | yes |
| `kernel.kexec_load_disabled` | `1` | No other kernel started on top of this one (KSPP) | yes |
| `kernel.panic` | `10` | A kernel that panics reboots ten seconds after, its message on the console; Debian's stays where it stopped, and a machine without a watchdog with it (Q-296) | yes |
| `kernel.sysrq` | `0` | No magic SysRq keys: nothing at the keyboard acts on the kernel without a credential (KSPP) | yes |
| `kernel.unprivileged_bpf_disabled`, `net.core.bpf_jit_harden` | `1`, `2` | BPF for root alone, for good, and its compiled programs hardened (KSPP) | both |
| `kernel.perf_event_paranoid` | `3` | No performance counters for an account that is not root — Debian's own value, said | yes |
| `fs.protected_fifos`, `fs.protected_regular` | `2`, `2` | A FIFO or a file somebody else made in a directory everybody may write to is not opened for writing by its name (KSPP) — both were `0` on an atomos machine | both |
| `fs.protected_symlinks`, `fs.protected_hardlinks` | `1`, `1` | No link followed, and no hard link made, to a file somebody else owns in a directory everybody may write to (KSPP) — systemd's own values, said so that they are checked | both |
| `dev.tty.legacy_tiocsti` | `0` | Nothing pushes characters into somebody else's terminal as if they had been typed (KSPP) — the Debian kernel's value, said | yes |
| `vm.unprivileged_userfaultfd` | `0` | No page fault handled for the kernel by a program of an account's, which is how a race in the kernel is held open long enough to win (KSPP) — the Debian kernel's value, said | yes |
| `net.ipv4.ip_forward` | `1` or `0` | The role, as above. Written either way: "forwarding is off" is a setting somebody can read, and an absent line is a default somebody has to look up | yes |

### The kernel's command line

Not a file this module writes: the command line is part of the
[UKI](../output/uki.md), so the delivery step writes it — from one list,
`atomos_config::expectations::KERNEL_COMMAND_LINE`, which the claims below
ask the running kernel about word by word. After the writable layer's share
(`atomos.upper_size=50%`, [memory](memory.md)):

| Word | Why | Claimed |
| --- | --- | --- |
| `lockdown=integrity`, `module.sig_enforce=1` | Only a signed module loads: what replaced locking module loading ([below](#hardening), §12, Q-064) | both |
| `module_blacklist=dccp,dccp_diag,…,vivid` | And of the signed ones, none [the blocklist](#the-blocklist) names: the kernel refuses each by its name, however it is asked to load it | yes |
| `init_on_alloc=1`, `init_on_free=1` | Memory is wiped as it is handed out and as it is given back: what a freed page held is not there for whoever is given it next. The first is Debian's default | both |
| `slab_nomerge` | Every kind of the kernel's objects in a cache of its own: an overflow in one cannot reach another that only happened to be the same size. Debian's kernel merged 124 caches into others | yes |
| `page_alloc.shuffle=1` | Free pages handed out in an order nobody can predict | yes |
| `randomize_kstack_offset=on`, `hardened_usercopy=1` | A system call's stack at an offset of its own each time; a copy between a program and the kernel checked against the bounds of its object. Debian's defaults, which the kernel reports nowhere | on the line alone — nothing reports them |
| `vsyscall=none` | No page of code at the same address in every process. Debian's default | yes |
| `iommu.passthrough=0`, `iommu.strict=1` | What a device reads and writes goes through the IOMMU, and a mapping taken back is gone at once rather than at the next batch. The first is Debian's default. One device is excepted: Debian's kernel (`CONFIG_INTEL_IOMMU_DEFAULT_ON_INTGPU_OFF`) gives Intel's integrated GPU a one-to-one domain, which `iommu.passthrough=0` does not reach; `intel_iommu=on` would translate it too, and is to be measured per hardware | both |
| `proc_mem.force_override=never` | Nothing writes through `/proc/<pid>/mem` to what a process mapped read-only — a debugger's privilege, and a way past a process's protection of its own code. Debian's kernel lets root do it | yes |
| `kfence.sample_interval=100`, `kfence.deferrable=1` | A sample of the kernel's allocations watched for a write past their end and a use after they were freed, cheaply enough for a machine in use; taken while the processor is awake anyway, where the kernel's own timer for it woke an idle one ten times a second, the most of anything on an idle router (the long run at ea0d39c0) | both |
| `ia32_emulation=0` | No 32-bit program runs, and no 32-bit system call is taken: a second way into the kernel that nothing an image ships uses. A container's image of 32-bit programs does not run either (Q-267) | yes |

Five of them are Debian's defaults already, and written out as the writable
layer's share is: a value somebody can read in the image they hold is worth
more than one they have to look up, and a Debian kernel whose default moved
does not move the image. What the rest cost is
[measurement 0063](../measurements/0063-the-kernels-command-line.md).

**The line the kernel runs with is the image's own** ([decision
0102](../decisions/0102-the-image-s-own-command-line.md)). The UKI's
`.cmdline` is replaceable: where Secure Boot is off, systemd's stub takes
the load options of the boot entry that started it for the kernel's command
line, and some firmware hands every entry of its own vendor data. So the
same line is carried in the initramfs too, where no boot entry reaches, and
[`atomos-init`](../boot/atomos-init.md#the-images-own-command-line) holds the
kernel's line to it before it starts anything of the system: a kernel
started without these words never runs it. And the claim
`hardening:kernel/command_line` asks the running machine that each word is
the last of its name on `/proc/cmdline` -- none taken back by a later one,
the two the kernel reports nowhere among them.

### The blocklist

The kernel holds it: one word of its command line, `module_blacklist=`, every
name the list holds, apart by commas, as Kbuild spells a module's name (with
`_` where a file's name has `-`). The kernel reads it once, as it boots, into a
parameter nobody can change while it runs, and compares every module's name
with it before anything of the module runs, right after the signature is
checked (`blacklisted()`, called by `early_mod_check()` from `load_module()`
after `module_sig_check()`, read in Debian's `linux-source-6.12`
6.12.122-1, `kernel/module/main.c`, and seen in the testkit's QEMU guest): a
listed module is refused with `EPERM`, and the
kernel's log says `Module <name> is blacklisted`. Whoever asks -- the kernel's
own `request_module`, `modprobe` from udev by a device's alias, `modprobe` for
a dependency of another module, or `insmod` of a signed copy from any path --
is refused alike, and no program runs for it. kmod's
`install <module> /bin/false`, which this replaced, ran a shell line for each
refusal (`modprobe.d(5)`) and stopped nothing that did not ask `modprobe`.

Every module that depends on a blocked one is named in its own right, so each
is refused by its own name. The word is some 690 bytes of the line; the whole
line, a test image's longest and atomos Setup's profile included, stays under
the 2,047 bytes an x86-64 kernel takes (`COMMAND_LINE_SIZE`,
`arch/x86/include/asm/setup.h`, held by `deliver`'s tests).

The word is for Debian's kernel, which builds these modules and signs them
with Debian's key. Once the images boot atomos's own kernel, built with the
listed modules `=n` (01-kernelline) and signing its modules with a key of
atomos's own (02-kernelsign), no listed module can exist or be signed for
it, and the block that switches the images over removes the word (roadmap
M4.144).

| Category | Modules |
| --- | --- |
| Network protocols no atomos machine speaks and no hardware needs | `dccp`, `sctp`, `rds`, `tipc`, `kcm`, `smc`, `llc2`, AppleTalk with `psnap` and `p8022`, `rxrpc` with `kafs`, and amateur radio — `ax25`, `netrom`, `rose` and the drivers that exist only to carry them — each with its diagnostic and transport modules |
| FireWire | `firewire-core` and everything built on it: `firewire-ohci`, `-sbp2`, `-net`, `sbp_target`, `firedtv`, and the FireWire sound drivers |
| Old and exotic filesystems | `cramfs`, `freevxfs`, `jffs2`, `hfs`, `hfsplus`, `gfs2`, and `adfs`, `affs`, `befs`, `bfs`, `efs`, `hpfs`, `minix`, `nilfs2`, `omfs`, `qnx4`, `qnx6`, `romfs`, `sysv`, `ufs` |
| A test driver | `vivid`, a virtual video device that has been the way in for more than one privilege escalation |
| The iSCSI initiator | `scsi_transport_iscsi`, `libiscsi`, `libiscsi_tcp`, `iscsi_tcp`, and the adapters that offload it: `libcxgbi`, `cxgb3i`, `cxgb4i`, `bnx2i`, `qedi`, `be2iscsi`, `qla4xxx`, `ib_iser`. No atomos machine attaches iSCSI storage, and a disk an iSCSI target announces hands udev words that systemd before 261 passes on unchecked to start units as root -- the workaround of GHSA-m8q3-73v4-wvg7 ([decision 0337](../decisions/0337-what-a-machine-takes-from-outside-its-image.md)) |

The names are the Debian kernel's own. The full list is
`atomos_config::expectations::blocklist::BLOCKED`, in the crate
documentation: the one source of the word, of dpkg's filters and of the
kernel step's proofs. The list is atomos's, one for every image (Q-064):
no project has an exception from it, and no file on a machine makes one.

**What is blocked is not shipped either** (the owner, 2026-12-20): the same
list keeps each module's file out of the kernel's package as dpkg unpacks it,
and the kernel step proves that no module that stayed needs one that went
([kernel](kernel.md#no-module-that-is-blocked-and-none-that-needs-one)). The
kernel's refusal stays, as defence in depth: a module that reaches the machine
another way is refused all the same. None of them is built into Debian's
kernel, where no refusal by name would meet it: the kernel step refuses a
kernel whose `modules.builtin` names one. A Mac's HFS+ disk or a FireWire audio interface
does not work on an atomos machine. ISO 9660 discs are not affected: `isofs`
is not blocked, and neither is UDF.

### UDF, read-only

UDF is not blocked (Q-636, [decision 0203](../decisions/0203-udf-mounted-read-only.md)):
DVDs, Blu-ray discs and Windows' installation media are UDF -- a Windows ISO
holds its files in UDF alone, behind an ISO 9660 volume with one note in it --
and the kernel loads the driver only when somebody mounts such a medium. Where
nobody does, nothing changes. One rule for every machine, as the owner
decided it: no role mounts UDF read and written.

A person mounts a medium through udisks, which mounts UDF **read-only, and
nothing else**. udisks puts a filesystem's defaults before what a caller asks
for and lets the mount have only what the merged allow list holds, the
`[defaults]` group's merged into every filesystem's -- `rw` among them -- so
a UDF list without `rw` would not keep `rw` from UDF. The file takes `rw` out
of `[defaults]`, gives it back in the list of each filesystem a person writes
to (FAT, exFAT, NTFS through `ntfs3` or `ntfs-3g`, ext2 to ext4, Btrfs, F2FS,
XFS, ReiserFS), and makes `ro` UDF's default. Each list there replaces
udisks's own for its filesystem, so each is udisks 2.10's, word for word,
with `rw` added. What does change beside UDF: a filesystem whose list the
file does not give `rw` back to -- ISO 9660, which no drive writes, and HFS+,
which is blocked, are the two udisks has lists for -- and every filesystem
udisks has no list for is still mounted as the kernel mounts it by default,
but a caller's explicit `rw` there is refused too.

A caller may name the type itself, and udisks then reads the lists of
`found:named`, the signature it found, in lower case, before the type named
(udisks 2.10.1's `calculate_fs_type` lowers the probed `ID_FS_TYPE` with
`g_ascii_strdown`, and the key is built from that; libblkid's `VMFS` and
`ReFS` are looked up as `vmfs` and `refs`).
So UDF's lists are laid once more under each signature libblkid reports for a
filesystem -- 46 of them, `iso9660:udf` and `vfat:udf` among them -- and a
medium that names itself another filesystem and is mounted as `udf` is
read-only too. Without those lines it was not: a writable UDF that udisks
found as ISO 9660 or as FAT, mounted with `udf` named, came up read and
written.

All of it measured with udisks 2.10.1 itself, Debian 13's, against the
module's file and against udisks's built-in lists alone, on the
Windows-style image, a writable UDF of `mkudffs`, and that writable UDF found
as ISO 9660 and as FAT ([measurement
0153](../measurements/0153-a-windows-style-udf-disc-read-only.md)): with the
file every UDF mount is `ro` and every `rw` asked for is refused (``Mount
option `rw' is not allowed``), FAT keeps `rw`; without it the writable UDF is
mounted read and written by default.

The file goes with its one reader: it is laid where the configuration
installs udisks -- `udisks2` named in `packages` -- and nowhere else, and so
is its claim (decision 0203, amended 2026-12-24). That declaration is the one
way udisks enters an image: the build refuses an image that would hold
`udisks2` by any other, a package that needs it or a module's list, naming
what asks for it, before the first step runs and again on the finished tree,
as the project's consent is held ([packages](packages.md#pitfalls)). So no
udisks runs without its rule, and no machine without udisks carries a file
only udisks reads. It is a place the hardening lives, which no copy reaches
([files](files.md)), on every machine. Nor does udisks share an image with
`polkitd`: udisks asks polkit one action for a check, a repair and a label
alike, so a seated person would check and repair a medium as root, and the
pair is refused at validation and by the build (decision 0203).

The kernel does its part for the media UDF is used for: a partition whose
access type is read-only -- a pressed disc's, an ISO file's -- is refused read
and written (`-EACCES`), whoever asks. Measured on a booted machine by the
claim below, with an image laid out as Windows' installation media are.

**A UDF medium is mounted only by an act of the person, in an unlocked
session -- never by an automount** (decision 0203). A disc put into a drive
the machine already has is no new device, so the hold Q-594 puts on new
devices does not stop it; a volume monitor that mounted every disc it saw
would hand a crafted one to the driver's reading code with nobody asking.
No image ships an automounter today. The desktop's Files is held to the
rule by M22.123, with M22.23: it is to mount what the person opens and
never to pass udisks a type of its own -- a rule for it to meet, proved
when it is built, not yet a fact of any image.

What read-only does not do, said to the owner with the decision: it removes
the code that writes UDF from what a crafted medium reaches, not the code
that reads its metadata, which the person's own mount reaches. And root
mounts what it likes: root is not a person a medium deceives. A rule in
`/etc/udev/rules.d` setting `UDISKS_MOUNT_OPTIONS_*` overrides this file;
that directory is not yet a place the hardening lives.

Which media reach udisks at all is decided elsewhere: optical discs and ISO
files a person opens do; a USB stick in an unlocked session opens through the
confined reader and is never a kernel mount (Q-594, M4.84), so a stick
Windows formatted as UDF goes that way, once that is built. Decision 0203 is
about optical discs and ISO files alone.

### No person holds a graphics card

`/etc/udev/rules.d/72-atomos-graphics-device.rules`, on every machine
([decision 0293](../decisions/0293-the-graphics-device-s-five-rules.md), rule 1):

```
SUBSYSTEM=="drm", KERNEL=="card[0-9]*", TAG-="uaccess"
```

Debian's `70-uaccess.rules` tags every graphics card's primary node,
`/dev/dri/card*`, for `uaccess`, and the person in front of the seat is
given an ACL entry on it -- by udev's builtin in `73-seat-late.rules` when
the device comes, and by logind whenever the seat's active session changes;
both find the nodes by the tag as it is now (udev's *current* tags, which a
rule's `TAG-=` takes back; udev's index of every tag a device ever had
keeps it). Whoever opens a card while no session holds
DRM's master becomes its master, may take it again later, and as master is
handed a handle to every framebuffer on the card, whoever made it
(`DRM_IOCTL_MODE_GETFB2`) -- the picture of every other session among them.
The rule takes the tag back between the two, so no person's process opens a
card at all: a session's compositor is handed its card by logind, which
opens it as root. The GPUs' render nodes keep their tag: a render node draws
and sets no mode, and every app draws on one. A person at a text console is
the seat's active session as much as one at a desktop, so the rule is on
every machine; where there is no card it matches nothing.

A copy into a directory udev reads rules from is refused (`files`), as one
into `sysctl.d` is: a rule after atomos's would grant the card again.

### A crash keeps no core, and is said without its secrets

A program that crashes leaves no copy of its memory anywhere (§12d): a core
file is a file of its own, with whatever secret the program held -- a key, a
passphrase, a person's document. And the crash is said, in the journal, so
that a fault is seen rather than lost -- without what the program held:
no secret, no document's content or name, in a log, at debug level either
(D-20261225-0413).

**What systemd's handler says.** Debian's `systemd-coredump` 257, told to
keep nothing (`Storage=none`) and to read nothing of the memory
(`ProcessSizeMax=0`), still writes every crashed process's environment
(`COREDUMP_ENVIRON`), its command line (`COREDUMP_CMDLINE`), the names of
its open files (`COREDUMP_OPEN_FDS`), its working directory
(`COREDUMP_CWD`), its `status`, `maps`, `limits`, `mountinfo` and `auxv`
into the journal: it gathers them from `/proc` as root before it looks at
its configuration, and no setting of its own leaves them out
(`coredump.c`'s `gather_pid_metadata_from_procfs`, 257.13; none of
`coredump.conf(5)`'s keys reaches it, and none to systemd 264 adds one).
Measured on a running machine: a unit with a token in its environment, a
document's name in its argument and that document open, crashed by
`SIGSEGV`, had all four in its entry
([measurement 0410](../measurements/0410-what-a-crash-says-in-the-journal.md)).
A filter that deletes afterwards is no answer -- the entry is written
first -- and a patch to systemd is not atomos's to carry.

**atomos's handler.** The kernel hands every crash through a pipe to
`atomos-crash-handler`, a program of atomos's own
([`crates/atomos-crash-handler`](../../crates/atomos-crash-handler/src/lib.rs)),
started by the kernel as root with the crash's process, thread, signal,
user and a pidfd of the process (`%P %I %s %u %F`, `core(5)`), and its own
account's user and group as two words the build wrote (`641 641`). It reads
only what names the crash: the crashed thread's `stat` -- that it is
dumping its core, and its instruction pointer --, the program's file
through `exe`, the one line of `maps` that holds the instruction and,
where that line maps a file's instructions, that file through
`map_files`, and the process's `cgroup`. It reads none of the core the
kernel writes to it, nor `environ`, `cmdline`, `fd`, `cwd` or `comm`. As
root it parses only what the kernel itself writes: its own pidfd's
`fdinfo`, the thread's `stat` -- read from its last bracket on, past the
name the program gave the thread -- and of each line of `maps` its range
and its permissions, all that `map_files` needs to open the file the
instruction is in. The bytes the crashed process's user may shape -- the
`exe` link's path, the crash site's line of `maps` with its path, and
`cgroup`, whose groups below a person's own manager she names -- it keeps
unread. It opens the program's file and the crash site's file by the
process's own links, each told first by a descriptor that opens nothing
(`O_PATH`): a regular file on a file system of the machine's own alone --
never a device, a pipe, or a file NFS, FUSE, SMB, 9P, Ceph or AFS serves,
told by `fstatfs(2)`. It checks the pidfd is the crash's process and that
the process has not ended after the last read; then it leaves root's user
-- no supplementary group, its user and group real, effective and saved,
which takes every capability with them -- for an account of its own,
`atomos-crash`, which this module makes on every image and which nothing
else runs as -- its user and group the last two words of the pattern,
written by the build: the number the account's name leads to, which the
account module gives it (decision 0295's way) and this module holds its
own group to, or refuses the image. The handler asks no service for them,
so a crash before any service answers, early in the boot or late in a
shutdown, is read whole
([decision 0317](../decisions/0317-programs-ask-systemd-s-user-database.md)
as amended 2026-12-27); a pattern that names root's user or group has it
parse nothing, and say why. Then it hands what it kept and the two open
files to its reading helper -- its own program, started through
atomos-confinement's launcher, which confines itself in all five layers of
[decision 0139](../decisions/0139-the-desktop-s-helpers-confine-themselves.md)
(its limits, no capability, `no_new_privs` and no dump, a Landlock domain
with no place, its list of system calls) before it reads a byte, looks up
nothing by a path, and parses the paths, the control group and the
program's and the module's ELF headers. A helper that fails, is refused
its confinement or answers what does not read costs the crash its details
alone: it is said by the kernel's words, and why the rest is missing. A
crash of the helper starts no other handler: confined, it may not be
dumped, which the kernel hands to no handler; and a crash of the handler's
own account is read no further. The whole reading, the helper's answer
among it, runs under a deadline of ten seconds, past which the crash is
said by the kernel's words alone, and why: the kernel holds the crashed
process, and one of the sixteen handlers that may run at once, until the
handler ends, and a call that never answers would hold both. The account
change is by hand until atomos-confinement has an account layer of its
own (`become_account`, 04-selfconfinement). It
writes nothing but one journal entry (`PROCESS_CRASHED`) -- or, where
journald does not take it at once (its queue full, or stopped), the same
line in the kernel's log, which journald reads once it runs again, so
that the crashed process the kernel holds for the handler is not held for
ever:
the process and its user, the signal, its unit or the person's unit, the
program's file name and build identifier, the file the instruction is in,
its build identifier and the instruction's address in it, and atomos's
version. That is what a developer needs to find a crash -- the build
identifier finds the exact binary and its debug information, the address
the function and line. A file is named only where it maps instructions
that may run and reads as a program's or a library's: an instruction in a
document mapped to be read, or in memory the kernel names like a file
(`/memfd:`, `/SYSV`, `/dev/`), is said by its address alone. A backtrace
beyond that frame is not said: it would need the stack, which is the
program's memory.

**What remains, and is not the handler's.** Two kinds of line still say
something a program was given. The kernel's own lines of a crash it could
not hand over name the process by the name it gave its thread (`comm`,
fifteen bytes at most, which a program may set to a document's name):
`coredump: <pid>(<comm>): over core_pipe_limit, skipping core dump` once
sixteen crashes wait at once, and `|<handler> pipe failed` for a handler
that could not be started (Linux 6.12, `fs/coredump.c` by
`coredump_report_failure`) -- rare, and outside atomos's reach without a
patch to the kernel. And every entry a program says itself while it runs
carries journald's own stamp of its command line (`_CMDLINE`,
`systemd.journal-fields(7)`), which holds a document's name where the
program was given one to open: journald adds it to every entry of every
process, crash or not, and no setting of `journald.conf(5)` leaves it out.
The desktop test below saw it once, with the Text Editor started by its
path and a document's name as its argument: the name was in its own
entries' `_CMDLINE`, none in the crash's. That is a matter of how a
person's programs are handed documents, not of crashes, and is roadmap
M22.439's ([measurement
0416](../measurements/0416-a-document-s-name-and-the-command-line.md)): every
launcher hands an app of atomos its documents over the session's bus, by
`org.freedesktop.Application.Open`, and no app's desktop entry takes them
on its command line, so the crash test hands the Text Editor its document
that way and finds the mark in no entry at all, the editor's own among
them. What stays -- a foreign program such as Chromium, which GIO starts
with the document's path as its argument, and a name a person types on a
command line -- is said in that measurement.

The other ways the owner left open: no handler at all -- an empty
`core_pattern`, which the kernel takes as a file it cannot open -- keeps
nothing and says nothing, so a crash by `SIGABRT` or `SIGQUIT`, which the
kernel's own line never mentions, would go unseen; the kernel's own `core`
with a limit of nought for every process keeps nothing only while no root
process raises its limit. Each loses what a developer needs, so the
handler is atomos's own.

The kernel's own line of a fault is switched off (`debug.exception-trace`):
it showed the bytes around the instruction and the thread's name. What it
said beyond the handler -- the address the fault was at -- is lost with
it; the handler's instruction address finds the place.

Measured by a real crash: the QEMU test below crashes a marked program of
root's, one of an account's, and, on the desktop, a person's program
handed a marked document by `Open`, and each is said once, by its
program, unit and signal, with its mark in no entry since the crash, the
program's own among them (above).

### The generators atomos switches off

Four of systemd's own generators are masked on every image, by a link to
`/dev/null` at `/etc/systemd/system-generators/<name>`, the way
[`systemd.generator(7)`](https://www.freedesktop.org/software/systemd/man/257/systemd.generator.html)
disables one. The list is `atomos_config::expectations::MASKED_GENERATORS`,
each with its reason; the claims `hardening:generator_masked/<name>` hold the
running machine to it.

| Generator | Why it does not run | What atomos has instead |
| --- | --- | --- |
| `systemd-ssh-generator` | Wherever `sshd` is installed -- by the [`ssh`](ssh.md) block or by a package -- it binds it to sockets of its own: `AF_VSOCK` port 22 in a virtual machine, `/run/ssh-unix-local/socket` always, and whatever `systemd.ssh_listen=` on the kernel's command line or the `ssh.listen` credential names. Each is a way in by SSH the `ssh` block did not declare, past the firewall's rules for `reachable_from`. atomos uses none of them: SSH is the `ssh` block's, on the networks it names. And in a virtual machine without vsock the generator fails at every boot (`Failed to query local AF_VSOCK CID: Cannot assign requested address`, the desktop demonstration of 2026-12-21) | the `ssh` block's `sshd`, on the networks it names, past the firewall's rules for `reachable_from` |
| `systemd-debug-generator` | It writes any unit, and any drop-in over one, that a `systemd.extra-unit.*` or `systemd.unit-dropin.*` credential carries -- a unit of the credential's, run as root at the next boot of a signed image whose sealed secrets open -- and masks and starts units by `systemd.mask=`, `systemd.wants=` and `systemd.debug_shell` on the command line ([decision 0337](../decisions/0337-what-a-machine-takes-from-outside-its-image.md)) | the image's own units, as its build writes them; no debug shell |
| `systemd-fstab-generator` | It mounts whatever the `fstab.extra` credential names, wherever it says, and an atomos machine has no `/etc/fstab` of its own for it to read (master prompt D-30): its mounts are units of the unit builder's ([decision 0337](../decisions/0337-what-a-machine-takes-from-outside-its-image.md)) | the image's mount units, named as systemd names them (master prompt D-30) |
| `systemd-getty-generator` | It starts a text login on the serial line `console=` names, on each line the `getty.ttys.serial` credential names, on a hypervisor's console and in a container; no atomos machine has a text login on any console (the owner's D-20261226-1715; decision 0337, amended 2026-12-27) | SSH, by the accounts the configuration names; the console carries messages and the vault's passphrase prompt alone ([no login at a console](#no-login-at-a-console)) |

Masking is systemd's own documented way to switch a generator off, and one
way for the four; it replaces the switch `systemd.ssh_auto=no`, which left
the generator reading the `ssh.listen` credential and `systemd.ssh_listen=`
(decision 0337, 2026-12-25). Generators are no units: the image's preset,
which refuses a mask of its own, decides units alone. The claim
`hardening:ssh_declared_only` asks the effect -- no socket of `sshd`'s but
the `ssh` block's. The ssh generator is masked on every image rather than on
those with `sshd`: it does nothing where there is no `sshd`, and one way on every image
is one fewer case to reason about. A boot of every QEMU acceptance test
fails where any generator says it failed (`no_generator_failed`, beside the check that
nothing failed to start): what a failed generator would have made is missing
without any unit failing, so its line is its only trace.

### No login at a console

No image starts a text login on any console -- a virtual terminal, the
serial line of a virtual machine or a server, a hypervisor's console -- and
a machine is administered by SSH (the owner, 2026-12-26 17:15,
D-20261226-1715). Each way systemd 257 has to start one is closed by its
own facility: the login on the first virtual terminal, which Debian's
script enables (`systemctl enable getty@tty1.service || true`), finds no
unit to enable, so no link is made; the getty generator is
masked (above); logind is told `NAutoVTs=0` and `ReserveVT=0`
(`/etc/systemd/logind.conf.d/atomos-consoles.conf`), so it starts none on a
terminal a person switches to and reserves none; and the units themselves
-- `getty@.service`, its alias `autovt@.service`, `serial-getty@.service`,
`console-getty.service`, `container-getty@.service` and Debian's
`getty-static.service` -- are not unpacked ([apt](apt.md)).

What a console carries is one declared set,
`atomos_config::expectations::CONSOLES`, each with what a person sees of
it: emergency and rescue mode -- systemd's words, then sulogin's refusal,
as root's account is locked, and on Enter the machine's start again --
the vault's passphrase prompt by systemd's agent on the kernel's console
and the keyring's on the serial line, and the holder of a compositor's
session's console, the kiosk's or the desktop's
([decision 0293](../decisions/0293-the-graphics-device-s-five-rules.md), rule 2),
where `atomos-init` holds the console for the session and opens no login.
systemd's two other programs that
would hold a console are not in the image (the coordinator, 2026-12-27):
its first-boot questions, which would ask for root's password were their
condition ever met, and its storage target mode, which exports every disk
over NVMe-TCP without authentication once anything reaches its target.
Beside them stand the sessions the unit builder writes, exactly the units
`atomos_config::expectations::CONSOLE_SESSIONS` names, each with its kind
-- a kiosk's, the desktop's, and the login screen's compositor's, which
logs nobody in and is held to it: a session of logind's greeter class,
running the compositor in greeter mode alone, as an account of its own
without a shell, through a PAM service with no `auth` line and nothing
included, so that the login daemon alone authenticates (the coordinator's
ruling of 2026-12-27); the builder writes a session for no other unit, and a unit
of another name shaped like one is refused: systemd opens those through PAM without
asking anything. The build refuses an image that holds any other unit
that holds a terminal -- by `TTYPath=`, a terminal as its input or output,
`tty` or a terminal's device opened as a file, or a terminal its program
is given by an argument, its `--console` or a device's name -- one of the
declared that runs something other than declared (a drop-in that changes
emergency mode's program is refused), or an image that lacks one of
systemd's declared ones (`atomos_engine::audit::every_console_is_declared`,
REQ-LOGIN-169). A template whose program is given its line by the
instance's name alone, with no terminal said of it, is the one form the
rule cannot see; the gettys' templates are not unpacked, and `agetty`
leaves the image with M4.235. The
kernel's and PID 1's messages reach the console by its level, as before.

### What the machine takes from outside its image

systemd 257 imports credentials at boot from the firmware's SMBIOS table
(type 11) and from QEMU's firmware configuration device -- what a hypervisor
sets, or what is written into a physical machine's firmware -- and from the
kernel's command line, and its units and generators act on them as root
before anything of atomos's runs. An atomos machine takes one of them,
`atomos.vault`, for the keyring alone ([keyring](keyring.md)); every other is
closed on every image ([decision 0337](../decisions/0337-what-a-machine-takes-from-outside-its-image.md)):

- **The generators** above.
- **The services that import them**, each of systemd 257's units that says
  `ImportCredential=` (`atomos_config::expectations::CREDENTIAL_IMPORTS`):
  a drop-in of the image's, `15-atomos-credentials.conf`, resets it, so the
  service imports none: tmpfiles (`tmpfiles.extra`: any file;
  `ssh.authorized_keys.root`), sysusers (`passwd.*`: root's password;
  firstboot, which took it too, is not in the image), sysctl (`sysctl.extra`: every kernel setting), udev's loader
  (`udev.rules.*`: a rule whose `RUN` runs as root), and journald
  (`journal.forward_to_socket`). networkd and its generator, which would
  take `network.*`, are not in the image at all: dpkg leaves them out with
  networkd ([apt](apt.md#what-dpkg-leaves-out); the owner,
  D-20261226-1707), and the claims `hardening:importer_not_shipped/<unit>`
  ask systemd that it knows neither. The claims
  `hardening:credentials_refused/<unit>` ask
  systemd what each imports, and that it loaded the unit at all. The
  gettys, which would hand `agetty.*` and `login.*` on (`agetty.autologin`,
  `login.noauth`: a root shell at the console unasked), are not in the
  image at all ([no login at a console](#no-login-at-a-console)).
- **The debug shell**, `debug-shell.service`, masked: a root shell on
  `tty9` without a password, which nothing of atomos's starts and which a
  crafted storage device could start through udev before systemd 261
  (GHSA-m8q3-73v4-wvg7). `hardening:unit_masked/debug-shell.service`.
  Its file is not in the image either: dpkg leaves it out
  ([apt](apt.md)), and the mask stays as a second wall, which holds
  without the file.
- **The command line** is the image's own: `atomos-init` stops a boot whose
  line differs ([decision 0102](../decisions/0102-the-image-s-own-command-line.md)),
  so `systemd.set_credential=`, `systemd.mask=`, `systemd.wants=`,
  `systemd.run=` and the rest of systemd's words never reach systemd from
  outside the signed image.
- **The boot partition's `*.cred` files**, which systemd's stub hands an
  initramfs under `/.extra/credentials`, reach no systemd: the initramfs is
  `atomos-init`'s, which reads none of them, and systemd starts in the root
  alone.

What PID 1 reads itself stays as systemd reads it, from the hypervisor or the
firmware alone: `system.machine_id` (the machine's ID is `atomos-init`'s, from
the ESP, and systemd reuses it), `system.hostname` (the configuration's
`/etc/hostname` comes first) and `vmm.notify_socket` (systemd's boot progress
said to the hypervisor). None runs anything.

### systemd's advisories, until systemd 261

Three of systemd's advisories of 2026-08-10 are open in systemd 257.13,
Debian's for trixie: no 257 release and no trixie suite fixes them, and the
fixed releases are 258.8, 259.6, 260.2 and 261 on. Each is mitigated as its
own workaround says until the image takes systemd 261 or later (the
recipe's v263, roadmap M24.19), when the mitigation goes. The lists were
read at systemd 257.13 (`atomos_config::expectations::SYSTEMD_READ_AT`); a
test holds the program behaviour catalogue's `systemd` and `udev` to that
version (`the_ways_in_from_outside_were_read_at_the_systemd_the_image_takes`),
and the catalogue's first systemd of another version fails it, naming the
lists to read again and these mitigations to drop:

| Advisory | Mitigation | Claim |
| --- | --- | --- |
| GHSA-m8q3-73v4-wvg7 (udev: a storage device's words reach `SYSTEMD_WANTS`; medium) | The iSCSI initiator and its adapters on [the blocklist](#the-blocklist), the advisory's workaround; the debug shell masked, the unit it names | `hardening:not_shipped/iscsi`, `hardening:modules/blocked`, `hardening:unit_masked/debug-shell.service` |
| GHSA-5rm9-cc37-35gq (sd-json: a Varlink message of any depth; low) | `io.systemd.Credentials` and `io.systemd.Hostname` root's alone (`SocketMode=0600`, `15-atomos-varlink.conf`), the advisory's workaround. Open: PID 1's `io.systemd.ManagedOOM` and `userdb/io.systemd.DynamicUser`, which every account's name lookups ask | `hardening:varlink_for_root/<socket>` |
| GHSA-3jgj-3phh-hx5j (PID 1 stalled by one call with 500,000 names; low) | None: the workaround, no unprivileged access to PID 1's interfaces, takes `systemctl status` from every account | -- |

### The USB admission service

Every image carries `atomos-hotplug`, root's alone to run (`0700`), and two
units of it that the [unit module](systemd-unit.md) writes
([decision 0310](../decisions/0310-new-hardware-at-a-locked-machine-gets-no-driver.md),
"The unit"): `atomos-hotplug.service`, which decides which USB device and
interface gets a driver (`Root::Peripherals`), and
`atomos-hotplug-open.service`, which systemd starts once the service failed
for good and which opens every gate, loudly (`Root::PeripheralsOpening`).
Both start only where the kernel's command line holds new USB devices
(`ConditionKernelCommandLine=usbcore.authorized_default=0`), and no image
that ships carries that word yet: the build refuses a shipped line with it
(`atomos_config::expectations::USB_HOLDING_UNRELAYED`) until presence reaches
the service through a process that is not root (M4.176); only the QEMU
world's fitting sets it. Each is held under an exposure ceiling,
`ADMISSION_EXPOSURE` (1.5, the unit scoring 1.2 with systemd 257) and
`OPENING_EXPOSURE` (1.2, scoring 0.9), by the claim
`hardening:confined/<unit>` on every machine -- `systemd-analyze security`
measures a unit that does not run as one that does -- and claimed running on
none (no `hardening:running/<unit>`) while no image holds new devices.

## Prerequisites

[`system-file`](system-file.md), through which both files are written.

Four of the promises claimed under `hardening:` are kept elsewhere, because
that is where the thing they are about is decided:

| Promise | Kept by |
| --- | --- |
| [The kernel's command line](#the-kernels-command-line): only signed modules load, memory is wiped, and the rest | The delivery step, because the kernel command line is part of the [UKI](../output/uki.md) |
| No daily `apt` run and no daily `dpkg` backup | The [package module](apt.md), after every install ([what a package arranges](../build/modules.md#what-a-package-arranges-that-this-machine-cannot-do)) |
| No private key material in the image | The look through the finished tree before anything is packed ([what the finished image may not carry](../build/modules.md#what-the-finished-image-may-not-carry)) |
| Debian's daemons run confined | The module that enables each, with a drop-in [`systemd-unit`](systemd-unit.md) writes -- [NetworkManager](networkmanager.md#hardening), and `wpa_supplicant`, which [`drivers`](drivers.md#hardening) brings with `wifi` -- or with a unit of atomos's own in place of the package's: [Kea](kea.md#hardening), and [Unbound](unbound.md#hardening) (amended 2026-12-23: its own account from its first instruction, Debian's unit not unpacked) |

## Declared ports

None. The firewall that closes every port is the [firewall](firewall.md)
module's; this one is about the kernel.

## Hardening

This page is the hardening. What it deliberately does **not** do is as much a
part of it:

- **Module loading is not locked.** Images used to set
  `kernel.modules_disabled=1` once the machine was up. That guarantee was given
  up on purpose, because a locked kernel is one in which a USB network adapter,
  a sound card or a dock plugged in after boot does nothing at all, with nothing
  in the journal saying a policy is why. Signed modules only, and the blocklist,
  replace it ([module loading stays open](../../CONTRIBUTING.md#module-loading-stays-open--a-guarantee-given-up-on-purpose),
  [Q-064](../QUESTIONS.md)).
- **What looks like a protocol and is also hardware stays loadable**: CAN, ATM,
  Phonet, L2TP and `qrtr`. Blocking them is the silent hardware failure §12
  rules out ([Q-074](../QUESTIONS.md)). NFC and 802.15.4 with `6lowpan` are
  the exception the owner's blocklist makes (B7, D-20261222-2254): no atomos
  machine has their hardware, and the line's kernel does not build them
  (roadmap M24.13).
- **What the machine itself needs stays loadable**: `squashfs`, because the
  image is one; `overlay` and `loop`, which mount it; `llc`, which the bridge's
  spanning tree needs; `bridge` and `8021q`; and `thunderbolt`, because docks and
  displays use it.
- **Some services run as their packages ship them**, each named with its
  reason in `atomos_config::expectations::AS_SHIPPED` (Q-091): `sshd`,
  because a session is a child of what confines it and a drop-in on it
  would confine every shell a user logs in to; the bus, which
  no network reaches and whose policy is what it lets through; systemd's own
  services, which systemd confines as far as each can be; NetworkManager's
  privileged helper, which ships confined; the service manager logind
  starts beside a session that holds the screen — the kiosk's — which runs as
  that account and has nothing to run. A package's oneshot — `nftables`, the
  keyboard and console set-up, waiting for the network — needs no entry: it
  has finished before anything could reach it. Every other running service,
  and every unit atomos writes, is held under an exposure ceiling or is a
  dated debt row, and the running machine is asked.
- **`rp_filter` is off, because the firewall filters reverse paths.** Its
  `fib saddr . iif oif missing drop`, before the connection tracker, is the
  same strict check by the kernel's own route lookup, under every routing
  table, for IPv4 and IPv6 alike, and loose on a WireGuard tunnel by name
  ([`firewall`](firewall.md#before-the-connection-tracker)); the kernel's
  setting would look every forwarded packet's route up a second time for
  nothing, and on every interface, as the kernel takes the larger of `all`
  and its own. CIS asks for `1`, and the check it stands for is the
  firewall's: the claims `firewall:unspoofed/<network>` send the forged
  source and see it dropped, with nothing else left to drop it. What the
  kernel logged as a martian the early chain counts.

## What the exposure score counts

`systemd-analyze security` scores a service unit from 0.0 to 10.0: the
weighted sum of about eighty settings that leave its process more than it
needs -- its user, its capabilities, its namespaces, the system calls,
address families and devices it may use, what of the file system it sees --
as systemd 257 weighs them. It measures the confinement systemd lays around
the process, never the program: `sshd`'s own separation of privileges and an
AppArmor profile count for nothing in it, which is why `ssh.service` scores
9.4 and is named in `AS_SHIPPED` rather than held to a number. A ceiling is
the score measured for the unit as atomos writes it, and the room a systemd
update moving a weight needs (each constant in
`atomos_config::expectations` says its measurement).

Every unit is held one of three ways, and `atomos_config::expectations::holding`
says which, as the running machine's claim does:

1. **Under its ceiling**, which the unit's own claim holds it to.
2. **As its package ships it**, named in `AS_SHIPPED` with its reason (Q-091).

3. **A debt row** of `UNHELD` (decision 0279 §5, proposed): the unit, why it
   has no ceiling yet, what settles it, the roadmap row whose work ends it
   (M4.116: each ceiling derived by the unit builder from the unit's grants)
   and its last day, no more than 92 days ahead. A test of the crate's own
   fails, in every run of its tests, once the day has passed or the row is
   built while the debt stands; only the owner extends a day
   ([REQ-SEC-1](../specification/security.md)).

A packaged daemon's row -- each of `AS_SHIPPED`, and each unit under a
ceiling whose program a package ships -- cites its dated research in
`RESEARCHED`: the module page whose "Cut to atomos" section read the
package's sources (CONTRIBUTING §12e), its **Checked:** date, and the day it
is due again, half a year on. The crate's tests hold each row to its page's
date and fail once the day due has passed (STD-SEC-34).

A unit that is none of them fails `hardening:exposure/every_unit_held` on the
running machine, and -- for the units atomos's modules write -- the in-process
test over every example before any machine runs.

## Cut to atomos

**Checked:** 2026-10-23

What was read:

- the [CIS Debian Linux 13 Benchmark](https://www.cisecurity.org/benchmark/debian_linux)
  1.0.0, sections 1.5 (process hardening) and 3.3 (network parameters), read
  through [ansible-lockdown's DEBIAN13-CIS](https://github.com/ansible-lockdown/DEBIAN13-CIS);
- the Kernel Self-Protection Project's [recommended settings](https://kspp.github.io/Recommended_Settings),
  its `sysctl`s and its kernel command line, against Debian 13's kernel
  6.12.113 and the configuration it is built with;
- the kernel's own [`sysctl` documentation](https://docs.kernel.org/admin-guide/sysctl/kernel.html)
  and [parameters](https://docs.kernel.org/admin-guide/kernel-parameters.html)
  for what each value means on Debian's 6.12.

What was decided: the tables above, every line with its reason; what the
settings cost and what they changed on a running machine is
[measurement 0041](../measurements/0041-kernel.md), the command line's
[measurement 0063](../measurements/0063-the-kernels-command-line.md).

Not taken, each with its reason:

- **`kernel.unprivileged_userns_clone=0`**, **`user.max_user_namespaces=0`**:
  the kiosk's browser confines every page in user namespaces of its own,
  systemd's `PrivateUsers=` needs them, and so does a container that runs
  as an account.
- **Locking module loading** (`kernel.modules_disabled`): hot-plug has to work;
  what is enforced instead is that only a signed module loads (§12, Q-064).
- **`kernel.yama.ptrace_scope=3`**, which no reboot undoes: `2` gives root the
  debugger when it needs one.
- **`pti=on`**: page tables isolated on a processor the kernel knows Meltdown
  does not reach, which doubled what a system call costs in 0063; on one it
  does reach, the kernel isolates them itself. Not taken (Q-267).
- **`nosmt`, `mitigations=auto,nosmt`**: half of every processor's threads
  switched off against attacks between two programs sharing a core. Not
  taken (Q-267).
- **`kernel.oops_limit=1`, `kernel.warn_limit=1`**: the machine stops at the
  kernel's first oops or warning, rather than running on with a kernel that
  may be under attack — or only buggy. Not taken (Q-267): each of the three
  costs speed, threads or a machine that keeps running, for good, and atomos
  does not reach that deep.
- **`slub_debug=FZ`, `page_poison=1`**: the second is what wiped freed pages
  before `init_on_free`, which does it; the first checks every one of the
  kernel's objects on every free, what `kfence` samples cheaply instead.
- **`hash_pointers=always`**: Linux 6.17's, and Debian 13's kernel is 6.12;
  `kernel.kptr_restrict=2` hides the pointers it would hash.
- **`cfi=kcfi`**: control-flow integrity for a kernel built with Clang, and
  Debian builds its kernel with GCC.
- **`vdso32=0`**: against a 32-bit vDSO at a fixed address, which only
  `COMPAT_VDSO` makes, and Debian's kernel is built without it.

## Tests

| Claim | Level | What is asked | What it proves |
| --- | --- | --- | --- |
| `hardening:syncookies`, `rp_filter/…`, `arp_filter/…`, `redirects/accept`, `redirects/send`, `source_route`, `martians`, `martians/default`, `icmp/…`, `aslr`, `kptr`, `dmesg`, `ipv6/…`, `ptrace`, `core_dumps/setuid`, `ldisc_autoload`, `kexec`, `panic/reboots`, `sysrq`, `bpf/…`, `perf`, `protected/…`, `tiocsti`, `userfaultfd` | L3 | The setting under `/proc/sys` on the running machine, read by the test daemon (`kernel-setting`) | The kernel is running with the value, not only a file asking for it -- the whole value, word by word, never a part of it. One claim per key marked claimed above. Broken as the kind is, by another value written there; the two that latch are unbreakable, and say so |
| `hardening:core_dumps`, `core_dumps/pipe_limit`, `core_dumps/kernel_line` | L3 | `kernel.core_pattern`, `kernel.core_pipe_limit` and `debug.exception-trace` under `/proc/sys` (`kernel-setting`) | Every crash is handed to atomos's handler, never written to a file, its process held for it, and the kernel's own line of a fault unsaid ([a crash keeps no core](#a-crash-keeps-no-core-and-is-said-without-its-secrets)) |
| `hardening:core_dumps/said` | L2 | The test daemon crashes a probe of its own by `SIGABRT`, marked in its environment, its argument, the name of the file it holds open and its working directory (`crash-said`) | The crash is said once, by its program, its signal, its build identifier, the daemon's unit and the crash site -- a module, its build identifier, an address --, sent by the handler as its own account rather than root, and the mark is in no field of any entry since. Broken by the kernel's pattern pointed at the daemon's stand-in for systemd-coredump, which says the environment, the command line, the open files and the working directory, as systemd 257 does; and given back |
| `hardening:redirects/accept/everywhere`, `redirects/send/everywhere`, `redirects/secure/everywhere` | L3 | `net.ipv4.conf.*.<direction>_redirects` under `/proc/sys`, every interface's (`kernel-setting`), is `0`; a name that matches no interface fails | No interface accepts, sends or trusts a redirect -- `lo` and the card included, which `all` alone left at `1`. Broken on the last interface the name matches |
| `hardening:ip_forward` | L3 | `net.ipv4.ip_forward` under `/proc/sys` (`kernel-setting`) is `1` with a provider network and `0` without | Forwarding follows the role -- the negative half is the one that catches a router nobody asked for |
| `hardening:modules/signed_only` | L2 | `/sys/module/module/parameters/sig_enforce` says `Y` | The kernel enforces module signatures |
| `hardening:modules/lockdown` | L2 | `/sys/kernel/security/lockdown` brackets `[integrity]` | The kernel is in integrity lockdown |
| `hardening:kernel/init_on_alloc`, `kernel/init_on_free` | L2 | This boot's kernel log, `journalctl --dmesg --boot`, says `heap alloc:on` and `heap free:on` after `mem auto-init:` | The kernel wipes memory both ways — said by the kernel as it set itself up, which a word it did not understand would not make it say. None of the claims of a word reads `/proc/cmdline`, which keeps such a word as faithfully as any other |
| `hardening:kernel/slab_nomerge` | L3 | `find /sys/kernel/slab -maxdepth 1 -type l` finds no link | No cache was merged into another: a merged one is a link to the one it went into |
| `hardening:kernel/page_alloc_shuffle` | L2 | `/sys/module/page_alloc/parameters/shuffle` is `Y` | The kernel shuffles its free pages |
| `hardening:kernel/vsyscall` | L3 | A process's map, `cat /proc/self/maps`, has no `[vsyscall]` | No page of code at a fixed address |
| `hardening:kernel/iommu_translated`, `kernel/iommu_strict` | L2 | This boot's kernel log says `Default domain type: Translated` and `TLB invalidation policy: strict mode` | Devices go through the IOMMU by default -- Intel's integrated GPU excepted, as above -- and what is taken back from them is gone at once |
| `hardening:kernel/proc_mem` | L3 | `dd` writes one byte through its shell's `/proc/$$/mem` into the first page the shell mapped read-only, and says `Input/output error` | A forced write is refused — which Debian's own kernel lets through |
| `hardening:kernel/ia32` | L3 | A static 32-bit program of 93 bytes that only exits, written to a filesystem of the claim's own -- every one the machine writes to is `noexec` -- and started by `bash`, which says `Exec format error` | The kernel refuses a 32-bit program. `bash` rather than a shell that would run the refused file as a script, in the C locale, so that the words are the same on every machine |
| `hardening:kernel/command_line` | L2 | Every word above is the last of its name on `/proc/cmdline`, its quotes taken off as the kernel takes them, read by `sh` word by word | The kernel was given the image's hardening, and nothing after it took a word of it back ([decision 0102](../decisions/0102-the-image-s-own-command-line.md)). The one claim that reads the line, beside those that ask what the kernel made of each word -- and the only one of `randomize_kstack_offset=on` and `hardened_usercopy=1`. A quoted value that holds a word of the image's fails it: the safe side of a reading by words |
| `hardening:kernel/kfence` | L2 | `/sys/module/kfence/parameters/sample_interval` is `100` | KFENCE samples. The one word a running machine can change, so the one with a breaker: sampling stopped, and started again |
| `hardening:kernel/kfence_deferrable` | L2 | `/sys/module/kfence/parameters/deferrable` is `Y` | KFENCE takes its sample while the processor is awake anyway, and wakes no idle one for it. Set at boot alone, so not broken on a running machine |
| `hardening:modules/blocked` | L2 | `/sys/module/kernel/parameters/module_blacklist` (root's alone to read) is the whole list, each name as Kbuild spells it | The kernel refuses every blocked module by its name. Set as it boots alone, so not broken on a running machine; the testkit's guest boots without the word and loads the module (below) |
| `hardening:not_shipped/protocols`, `/firewire`, `/filesystems`, `/test_drivers`, `/iscsi` | L2 | No file of `dccp`, `firewire-core`, `hfsplus`, `vivid` or `iscsi_tcp` in the running kernel's tree, and `modprobe --config=/dev/null --show-depends` says each is not found | Each category is not shipped ([kernel](kernel.md#no-module-that-is-blocked-and-none-that-needs-one)) |
| `hardening:modules/needs_met` | L2 | Every module of the running kernel's tree finds each module its `.modinfo` names, in the tree or built in | Leaving the blocked modules out broke nothing |
| `hardening:filesystems/udf_read_only` | L3 | The daemon writes an image laid out as Windows' installation media are -- UDF 1.02 behind an ISO 9660 bridge, its partition read-only, `autorun.inf` and a `sources/install.wim` of 5 GiB less 8 KiB, sparse -- to the directory the claim names, `/run`, and `mount --read-write -t udf -o loop` it: refused as write-protected. `mount --read-only`: mounted as `udf`, `ro` in `mountinfo`, the ISO 9660 note not shown, `autorun.inf` as written, `install.wim` of its size, nought at its start and its last block past 4 GiB as written. Unmounted -- every mount left there undone, the kernel's table read for it -- and the files taken away. Broken by a `blacklist udf` line in `modprobe.d`, which the mount's request for the alias `fs-udf` meets with no module and no program run, and the driver taken out | The kernel loads UDF, mounts it read-only and refuses a read-only medium read and written |
| `hardening:filesystems/udisks_udf_read_only` | L2 | `/etc/udisks2/mount_options.conf` is the module's text, whole -- `[defaults]` without `rw`, UDF's `ro`, UDF's lists under every other signature, the writable lists -- so a line allowing `rw` again anywhere in it fails the claim | udisks is told to mount UDF read-only and to refuse `rw`, on every machine whose `packages` name `udisks2` -- claimed there, at that line, and on no other; what udisks does with it is measurement 0153's and the module's test's |
| `hardening:graphics_device/cards_for_no_person` | L2 | `/etc/udev/rules.d/72-atomos-graphics-device.rules` is the module's text, whole: the `uaccess` tag taken off every `card[0-9]*` of the `drm` subsystem | No person's process is granted a graphics card's primary node (decision 0293, rule 1); that one is refused it is the desktop machine's QEMU test's, with a person in front |
| `hardening:blocked/not_squashfs` | L2 | `modprobe --showconfig` works and has no `install` or `blacklist` line for `squashfs` -- none of a package's: the kernel's own list leaves it out, as `hardening:modules/blocked` holds. Not a dry run: for a loaded module — and the root filesystem is a squashfs — that prints nothing whatever is configured | The image stays mountable |
| `hardening:generator_masked/systemd-ssh-generator`, `/systemd-debug-generator`, `/systemd-fstab-generator`, `/systemd-getty-generator` | L2 | `/etc/systemd/system-generators/<name>` is a link to `/dev/null` | systemd runs none of the four ([decision 0337](../decisions/0337-what-a-machine-takes-from-outside-its-image.md)). Broken by the link pointed elsewhere |
| `hardening:consoles/logind-file` | L1 | `/etc/systemd/logind.conf.d/atomos-consoles.conf` says `NAutoVTs=0` and `ReserveVT=0` | logind is told to start no login on a virtual terminal and to reserve none (D-20261226-1715) |
| `hardening:consoles/logind` | L3 | logind's own `NAutoVTs` property, read over the bus, is `u 0` | logind starts no login when a person switches to a virtual terminal. Broken by the file moved aside and logind told to read its configuration again, and mended the same way |
| `hardening:unit_masked/debug-shell.service` | L2 | `systemctl show --property=LoadState` says `LoadState=masked` | Nothing starts the debug shell, a device's `SYSTEMD_WANTS` among them. Broken by `systemctl unmask`, mended by `systemctl mask` |
| `hardening:credentials_refused/<unit>`, each of systemd 257's units that imports credentials and an image carries | L2 | `systemctl show --property=ImportCredential --property=LoadState` of the unit says `ImportCredential=` with nothing after it and `LoadState=loaded`: a name systemd has no unit of answers `not-found`, and holds nothing | The unit imports none of the credentials the machine was handed. Broken by a runtime drop-in that imports one glob again |
| `hardening:importer_not_shipped/systemd-network-generator.service`, `/systemd-networkd.service` | L2 | `systemctl show --property=LoadState` of the unit says `LoadState=not-found` | networkd and its generator, which would import `network.*`, are not in the image (`CREDENTIAL_IMPORTS_NOT_SHIPPED`; decision 0337, its note of 2026-12-26). Broken by a unit of the name that imports it, added in `/etc/systemd/system`, and taken away again |
| `hardening:varlink_for_root/systemd-creds.socket`, `/systemd-hostnamed.socket` | L2 | The socket's file is mode `0600` | Only root opens the two Varlink sockets until systemd 261 (GHSA-5rm9-cc37-35gq). Broken by its mode flipped |
| `hardening:not_periodic/apt-daily.timer`, `apt-daily-upgrade.timer`, `dpkg-db-backup.timer` | L3 | systemd knows no such unit (`systemctl show -P LoadState` says `not-found`) -- it went with the package tooling (Q-402) -- or `systemctl is-enabled <unit>` says `disabled`, where the image keeps its tooling. Broken by the timer enabled: the package's, or one put in `/etc/systemd/system` where there is none | Nothing periodic tries to administer a machine that is updated by being replaced |
| `hardening:confined/<unit>` | L3 | `systemd-analyze security --threshold=<ceiling> <unit>` passes, for the time service's units on every machine -- the steerer, the synchronising process and the waiter, and the server where the machine serves time ([time](time.md#hardening)) --, NetworkManager where there are networks, Unbound where one is served, Kea where one has a pool, `wpa_supplicant` where `wifi` is among the drivers, `atomos-keyring` where the vault opens at boot ([the keyring](../boot/atomos-keyring.md)), and the USB admission service's two units on every machine ([above](#the-usb-admission-service)) | systemd's own measure of what the daemon may do is under its ceiling on the running machine — the drop-in applied, and nothing lifted it |
| `hardening:running/<unit>` | L3 | `systemctl show --property=ActiveState <unit>` says `ActiveState=active`. Broken by the unit stopped, held stopped while it is asked as every unit a breaker stops is ([how each claim is broken](../boot/testd.md#how-each-claim-is-broken)) -- `wpa_supplicant`, which the bus starts for its name, NetworkManager asks for again as soon as it finds it gone -- and started again | It runs, confined: a measure of a unit nothing started says nothing |
| `hardening:exposure/every_unit_held` | L3 | Every service `systemctl` lists as running, and every unit atomos wrote under `/etc/systemd/system` (a file, no template) running or not, is held: under its exposure ceiling, which its own claim (`hardening:confined/<unit>`, `services:confined/<name>`) holds it to; run as its package ships it, named in `AS_SHIPPED` with its reason (Q-091); or a debt row of `UNHELD`, said with its score. Any other is named, with its score as `systemd-analyze security` gives it; a machine whose units systemd cannot list fails it. A unit of the test's own, in its slice, is not asked. Broken by a transient unit of nobody's | No unit is left without a ceiling unnoticed: a daemon a new package starts, or a unit of atomos's own written without one, fails the boot until somebody gives it its ceiling or writes down why not and until when ([below](#what-the-exposure-score-counts)) |
| `hardening:apparmor/nothing_denied` | L3 | AppArmor refused nothing in this boot, read by the test daemon itself (`nothing-denied`, roadmap M4.97) from the kernel's own audit records in the journal -- a line a process wrote that only looks like one is named as forged and counts for nothing -- each refusal named by its profile, operation and object, grouped by profile; and none of the kernel's records was lost unseen: records of the boot read at all and every serial of them, the audit status's count of records lost nought, the printk rate limit off (a test image's command line sets `sysctl.kernel.printk_ratelimit=0`), AppArmor's audit mode one that records refusals. A journal, a status or a mode that cannot be read fails it. A refusal a profile quiets itself (a `deny` rule) is the profile's decision and recorded only under the audit mode `noquiet` or `all`. `atomos test` asks it once more at the end of every run, on the image's line to its daemon, after every claim, disturbance and breaker and all of the prober's traffic, and that answer is the claim's; a refusal while the claims were broken fails the breaking run, but the one a breaker declares it provokes, while that breaker is broken. Not broken on a running machine yet: a refusal stays in the journal until the next boot, and the first profiles, whose breaker makes a confined service refuse, are M4.9's | AppArmor refused nothing any test did: a profile that blocks what its program needs, or an attack it stopped, fails the test that saw it, on every image |
| `hardening:apparmor/every_process_profiled` | L3 | On a server image -- no desktop, no kiosk -- every process of every running service, found by the unit's control group, has an AppArmor label ending ` (enforce)` (`/proc/<pid>/attr/apparmor/current`; a kernel without AppArmor reports none, which is as unconfined); a process of a unit that is a debt row of its own in `UNPROFILED` -- every unit seen running on the flagship, every daemon under a ceiling, the server units of `UNHELD`, systemd's that the claims start over the bus, each ended by roadmap M4.9 and due 2027-03-22 -- or of one of the configuration's own services passes, and is said with its program; a unit that is none of them fails, named, and the crate's tests hold every unit the exposure claim knows to a row. A running unit without a control group, a process whose program cannot be read, and a machine whose units cannot be listed fail it. Services are asked, not a login's session or PID 1's own; a kiosk runs a person's session, so its image waits with the desktop's half. Broken by a transient unit of nobody's | Every service of a server is confined by an enforcing profile, once M4.9 writes them; until then the debt is said on every boot and ends on its day |
| `hardening:no_private_keys` | L2 | No file under `/` begins like a private key — the host keys `sshd` made for itself on the first boot excepted | Whoever put one there, it is not on every machine built from this configuration |
| `hardening:no_snakeoil` | L2 | On every image, ssl-cert or not: neither `/etc/ssl/private/ssl-cert-snakeoil.key` nor `/etc/ssl/certs/ssl-cert-snakeoil.pem` is there -- as a file, a link or a dangling one -- and no link under `/etc/ssl/certs` names the certificate, by its name or its whole path. A directory it cannot search fails the claim. Broken by a certificate placed where ssl-cert's would be, and taken away | The snakeoil pair is not made, in the image or on the machine (the cryptography standard of 2026-12-13): a self-signed RSA-2048 certificate nothing atomos configures reads ([what a package makes for one machine](apt.md#what-a-package-makes-for-one-machine)) |
| `hardening:confinement/landlock`, `confinement/seccomp` | L3 | `atomos-testd confinement landlock` and `confinement seccomp`, each run by `systemd-run --wait --pipe --collect` in a transient unit of a name of its own for each run (`atomos-confinement-<layer>-<shell's PID>.service`) under `DynamicUser=yes` -- a user of its own, no capability, `no_new_privs`: the kernel answers `landlock_create_ruleset(LANDLOCK_CREATE_RULESET_VERSION)` with ABI 6 or later, and the process installs a seccomp filter. A process that holds a capability is refused, as one whose install would say nothing of a helper's. Broken by a drop-in over the units by their prefix (`atomos-confinement-<layer>-.service.d`), `SystemCallFilter=~landlock_create_ruleset` or `~seccomp` with `SystemCallErrorNumber=EPERM`, and taken away | The kernel lays the two layers of a helper's confinement that only it can ([decision 0139](../decisions/0139-the-desktop-s-helpers-confine-themselves.md)), for a process as unprivileged as a helper, on every image: a kernel built or started without Landlock, or one older than Linux 6.12, fails it. Neither layer can be taken from a running kernel, so the breaker takes the call from the claim's process -- what a kernel without the layer would leave a helper |
| `hardening:confined_helpers/landlock`, `confined_helpers/seccomp` | L3 | The same two layers, laid by `atomos-testd confinement <layer>` run by `systemd-run --wait --pipe --collect` in the transient unit `atomos-helpers-<layer>.service` under `DynamicUser=yes` and, each as a `--property=`, every wall the manifest compiler writes for a program whose helpers confine themselves ([decision 0323](../decisions/0323-one-description-per-program-on-systemd.md), `Helpers::Confined`): the baseline, `SystemCallFilter=@sandbox` after its `@system-service` and before `~@privileged ~@resources`, and a local socket alone -- systemd-run 257 takes no `RestrictAddressFamilies=none` for a transient unit, and `PrivateTmp=disconnected` only as `PrivateTmpEx=` (measured on atomos-build14, 2026-12-23). Broken by a drop-in over the unit (`atomos-helpers-<layer>.service.d`) that refuses it `@sandbox` (`SystemCallFilter=~@sandbox`) -- a refusal, since an empty `SystemCallFilter=` leaves a transient unit's filter as it was (measured on atomos-build14) -- and taken away | A service whose helpers confine themselves lets them (initstudy F-I1): `landlock_*` and `seccomp` are systemd's `@sandbox`, which `@system-service` leaves out, so that a helper under the baseline alone is refused its layers and ends before its work |

That a unit given a credential by a keyring starts after it (STD-SEC-77) is
not a claim of a running machine: a unit file is the same on every machine
built from it, and a template is only ever its instances there, so the image
audit asks it of the finished tree -- every service unit that loads a
credential from the keyring's socket or the early unlock's says `After=` the
unit until which nothing answers there -- the vault's gate, or the early
unlock -- or the build stops ([what the finished image may not
carry](../build/modules.md#what-the-finished-image-may-not-carry)). The firewall's half is
`firewall:before_the_network`: nothing is reached before the networks are up,
and they come up only after the ruleset. AppArmor's half waits for its
profiles (roadmap M4.9).

The module's own tests (`crates/atomos-modules/tests/hardening.rs`) are L1 and
tie the two halves together: every sysctl claim is a line the module writes, for
a provider and for a consumer configuration; the empty configuration gets every
setting; forwarding is `1` and `0` for the two roles and the line is never left
out; neither `modules_disabled` nor the unit that used to apply it can come back;
what the owner named is blocked while what the owner kept is not; and `systemd-ssh-generator` is masked
on the empty configuration and on a router's.
`udisks_s_mount_options_are_laid_where_its_package_is_declared_and_nowhere_else`
builds four machines and holds the file and its claim to the declaration:
laid and claimed where `packages` name `udisks2`, neither where they do not.
And `udf_is_mounted_read_only_and_every_written_filesystem_keeps_rw` holds
udisks's file to udisks 2.10's built-in lists and its rule of merging them:
UDF -- found as UDF, or named `udf` on a medium found as any of libblkid's
46 other filesystems -- gets `ro` unasked and `rw` is refused, and without
those lines a medium found as FAT and named `udf` would get no `ro`; every
other filesystem udisks has lists for keeps every option it had, `rw`
included, but ISO 9660, which no drive writes, and HFS+, which is blocked.
`udf_is_laid_under_every_signature_libblkid_finds_a_filesystem_as` holds the
list of signatures: 46, in udisks's lower case, every filesystem udisks has
lists of among them. What udisks itself does with the file is measurement
0153's.

The blocklist's own tests are `atomos-config`'s: every name of the list on
the command line once, as the kernel spells it, the word the one of its name
on the line; and a property test holding the kernel's comparison, modelled
on `blacklisted()`, to the list -- a module of any name, spelt with dashes or
underscores, is refused exactly when the list blocks it. `deliver`'s tests
hold every line an image or its test image boots with, measured or not,
under the kernel's `COMMAND_LINE_SIZE`.

The **oracle** --
`debian_s_kernel_has_no_blocked_module_built_in_and_none_needs_one_unlisted`,
run by the `mechanism` stage on a Debian kernel -- asks the two things a test
of our own cannot: from the kernel's own `modules.builtin`, that no blocked
module is built in, where the kernel's refusal by name never meets it; and
from its `modules.dep`, that nothing depending on a blocked module was left
out. A driver Debian adds next year that needs `firewire-core` is found there
([§7](../../CONTRIBUTING.md#generated-configuration-is-validated-by-the-tool-that-reads-it)).

The **QEMU test** --
`blocked::a_blocked_module_is_refused_by_the_kernel_by_its_name_and_loads_where_the_line_leaves_it_out`,
`atomos-testkit`'s -- boots Debian's kernel under Secure Boot with the
image's line and has PID 1, as root, load Debian's own signed `minix` with
`insmod` from a path of its own: refused with `Operation not permitted`, the
kernel saying `Module minix is blacklisted`, while `fat`, as signed and as
free of needs, loads beside it. Its breaker boots the same guest without the
word: the kernel lists nothing, and `minix` loads.

## Pitfalls

**There is no block**, and writing one is an unknown field rather than a switch:

```yaml refused syntax
# gw01.atomos.yaml
hardening:
  ip_forward: true
```

**A machine that joins two networks does not route between them.** Forwarding
follows from running a network (`role: provider`), never from being on two.

**IPv6 is off on every image.** A network that offers only IPv6 is a network
this machine cannot use.

**A blocked filesystem cannot be mounted.** A stick formatted `hfsplus`
cannot be mounted on an atomos machine: asking for the
filesystem's module runs `/bin/false` instead of loading it. That is the point.

**UDF is mounted read-only, when the person opens it.** A DVD, a Blu-ray
disc or a Windows ISO opens, and nothing on it can be changed: udisks, on a
machine that installs it, refuses `rw`, and the kernel refuses a read-only
medium read and written. Nothing in an
image mounts a disc on its own when it is put in, and M22.123 keeps the
desktop to that. A USB stick formatted as UDF goes
through the confined reader instead, as every stick does (Q-594).

**`dmesg` is root's.** `kernel.dmesg_restrict = 1` keeps the kernel log from
every other account.

**A module built on the machine loads only if it is signed** with a key the
kernel trusts — a DKMS build is the usual case. Debian signs every module it
ships, so the standard kernel loads everything it brings.

## Example

The minimum. Every setting above, the blocklist, and no forwarding:

```yaml
# gw01.atomos.yaml
```

A machine on somebody else's network. Still no forwarding — it runs no network
of its own:

```yaml
# laptop.atomos.yaml
networks:
  - network: office
    socket: pci-0000:00:10.0
    tagged: false
```

A router: the same settings, and `net.ipv4.ip_forward = 1`, because it runs a
network of its own.

```yaml
# gw01.atomos.yaml
networks:
  - network: private
    socket: pci-0000:00:10.0
    tagged: false
    role: provider
  - network: external
    socket: pci-0000:00:11.0
    tagged: false
dns:
  upstream: [9.9.9.9, 149.112.112.112]
vault:
  unlock: passphrase

acknowledge:
  - warning: state-in-memory
    digest: 51d43e018ac773eceb891e124234cb772570679b7dba58315b712078309a3ca7
    because: what it keeps is fetched or handed out again at every start
```

## See also

- [firewall](firewall.md) — the other half of "closed on every machine"
- [networks](networks.md) — the role that decides forwarding
- [kernel](kernel.md) — the kernel these settings apply to
- [apt](apt.md) — which keeps the periodic jobs off
- [§12, the hardening maxim](../../CONTRIBUTING.md#12-the-hardening-maxim)

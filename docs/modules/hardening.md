# hardening

## Summary

The kernel settings every image gets, the one the role decides, and the kernel
modules no atomos machine may load. One file on every machine,
`/etc/sysctl.d/90-atomos.conf`, and udisks's `/etc/udisks2/mount_options.conf`
where `packages` name `udisks2`
([UDF, read-only](#udf-read-only)), the links that switch off the
generators of systemd's no machine runs
([below](#the-generators-atomos-switches-off)), and the kernel's command
line, which the UKI carries ([below](#the-kernels-command-line)). There is no block
for this in the configuration and there will not be one —
[§12](../../CONTRIBUTING.md#12-the-hardening-maxim) says hardening is the
default and not switchable — so every image gets one `hardening` step, and the
configuration decides four things about it, none by a field of its own.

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

The configuration decides four things, **none by a field of its own**.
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

And who may trace a process ([below](#who-may-trace-a-process)): Yama's
ptrace scope is `1` where the configuration has a desktop session and `2`
everywhere else, with the word of the kernel's command line that goes with
it ([Q-577](../QUESTIONS.md)).

### The kernel settings

Written as `key = value`, after the distribution's own files, which is where a
system's own answer belongs. The rows are one table,
`atomos_config::expectations::kernel_settings`: the module writes the file from
it and the claims below ask the running kernel for each of its rows, so that
no setting is written that nothing asks for, nor asked for that nothing writes:

| Setting | Value | Why | Claimed |
| --- | --- | --- | --- |
| `net.ipv4.tcp_syncookies` | `1` | Somebody flooding half-open connections does not get to fill the table | yes |
| `net.ipv4.conf.all.rp_filter`, `.default.rp_filter` | `0` | Off: the firewall's early chain drops a packet claiming to come from a direction it could not have come from, by the same lookup, once ([below](#hardening)) | both |
| `net.ipv4.conf.all.arp_filter`, `.default.arp_filter` | `1` | The same reasoning, for ARP | both |
| `net.ipv4.conf.*.accept_redirects` | `0` | A redirect is being told where to send traffic by somebody who does not get to decide that. On **every** interface, not `all` and `default` alone: on a machine that does not forward the kernel takes one when `all` *or* the interface says so, and an interface that exists when the file is read — `lo`, the network card — was made with the kernel's own `1`, which `default` does not reach. `*` is every one systemd-sysctl finds, `default` among them, so those made later start at `0` too | `all`, and every interface |
| `net.ipv4.conf.*.send_redirects` | `0` | The same, the other way — sent when `all` or the interface says so, router or not | `all`, and every interface |
| `net.ipv4.conf.all.accept_source_route`, `.default.accept_source_route` | `0` | Source routing lets the sender pick the path, which is a way around every rule that depends on where a packet arrived | both |
| `net.ipv4.conf.all.log_martians` | `1` | Impossible addresses are the first sign of something misconfigured or somebody probing. The firewall's early chain drops the impossible sources it knows of first -- the loopback's and multicast's -- so the kernel never sees them to log: what it logs is what the ruleset did not foresee. On a router the forward chain drops and counts what no router forwards besides ([firewall](firewall.md#what-leaves-the-networks-it-serves)) | yes |
| `kernel.randomize_va_space` | `2` | Costs nothing | yes |
| `kernel.kptr_restrict` | `2` | Costs nothing | yes |
| `kernel.dmesg_restrict` | `1` | Costs nothing | yes |
| `net.ipv6.conf.all.disable_ipv6`, `.default.disable_ipv6` | `1` | Off until a link is on a network somebody else runs, where the Network Manager is to turn it on for that link alone (A-6, roadmap M21.28, not built yet); everywhere atomos serves it is off, and "off" is checkable (F06) | both |
| `net.ipv4.conf.*.secure_redirects` | `0` | A redirect from a gateway the machine already uses is still somebody else deciding where traffic goes (CIS 3.3) | `all`, and every interface |
| `net.ipv4.conf.default.log_martians` | `1` | And on an interface made later | yes |
| `net.ipv4.icmp_echo_ignore_broadcasts`, `icmp_ignore_bogus_error_responses` | `1` | The kernel's own defaults, said so that they are checked | both |
| `net.ipv4.conf.all.bc_forwarding` | `0` | No broadcast directed at a network behind the machine forwarded (RFC 2644, norms-r6): the kernel's own default, said so that it is checked | yes |
| `net.ipv4.icmp_ratelimit`, `net.ipv6.icmp.ratelimit` | `1000`, `1000` | The machine's ICMP errors to one destination a second apart at most, over either family (RFC 1812 4.3.2.8, RFC 4443 2.4 (f); norms-r6): the kernel's own defaults, said so that they are checked | both |
| `kernel.yama.ptrace_scope` | `1` where a desktop session is configured, `2` on every other image | Who may trace a process ([below](#who-may-trace-a-process)): decided by what the configuration contains, in one function (`PtraceScope::of`, Q-577) | yes, placed at the `desktop` block where that decides it |
| `kernel.core_pattern`, `fs.suid_dumpable` | `\|/bin/false`, `0` | A program that crashes leaves no copy of its memory behind — not a core file beside it, a file of its own with whatever secret it held (§12d); the kernel says it crashed, in the journal | both |
| `dev.tty.ldisc_autoload` | `0` | No line discipline loaded because an account asked for one (KSPP) | yes |
| `kernel.kexec_load_disabled` | `1` | No other kernel started on top of this one (KSPP) | yes |
| `kernel.io_uring_disabled` | `2` | No io_uring instance made for any process, root's included: io_uring's operations run past every seccomp filter, and the kernel's exploits have gone through it (D-20261227-1555-9; [decision 0139](../decisions/0139-the-desktop-s-helpers-confine-themselves.md) refuses it to every helper). The kernel's own switch, on the kernel every image lays -- Debian's, built with io_uring; the line's own kernel is built without it ([decision 0300](../decisions/0300-the-exit-from-debian.md)) -- on every image, by no role and by nothing the image holds | yes, and its effect |
| `kernel.panic` | `10` | A kernel that panics reboots ten seconds after, its message on the console, where a kernel left to Linux's default stays where it stopped, and a machine without a watchdog with it (Q-296). The line's kernel is built so (`CONFIG_PANIC_TIMEOUT=10`, roadmap M24.106), for a panic before the setting is applied; the setting stays the claim | yes |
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
[UKI](../output/uki.md), so the delivery step writes it — from
`atomos_config::expectations::kernel_command_line`: the words every image's
line carries, and last the one the image's ptrace scope decides, who may
force a write through `/proc/<pid>/mem` ([below](#who-may-trace-a-process)).
The claims below ask the running kernel about it word by word. After the
writable layer's share (`atomos.upper_size=50%`, [memory](memory.md)):

| Word | Why | Claimed |
| --- | --- | --- |
| `lockdown=integrity`, `module.sig_enforce=1` | Only a signed module loads: what replaced locking module loading ([below](#hardening), §12, Q-064) | both |
| `module_blacklist=dccp,dccp_diag,…,hid_picolcd` | And of the signed ones, none [the blocklist](#the-blocklist) names: the kernel refuses each by its name, however it is asked to load it | yes |
| `init_on_alloc=1`, `init_on_free=1` | Memory is wiped as it is handed out and as it is given back: what a freed page held is not there for whoever is given it next. The first is Debian's default | both |
| `slab_nomerge` | Every kind of the kernel's objects in a cache of its own: an overflow in one cannot reach another that only happened to be the same size. Debian's kernel merged 124 caches into others | yes |
| `page_alloc.shuffle=1` | Free pages handed out in an order nobody can predict | yes |
| `randomize_kstack_offset=on`, `hardened_usercopy=1` | A system call's stack at an offset of its own each time; a copy between a program and the kernel checked against the bounds of its object. Debian's defaults, which the kernel reports nowhere | on the line alone — nothing reports them |
| `vsyscall=none` | No page of code at the same address in every process. Debian's default; the line's own kernel has no vsyscall page to begin with (`CONFIG_LEGACY_VSYSCALL_NONE`, and no emulation, `CONFIG_X86_VSYSCALL_EMULATION` off, roadmap M24.106), and with the emulation goes the word's reader (`arch/x86/entry/vsyscall/Makefile@v7.3.10`): the word is to leave the line when the images switch to that kernel, as the blocklist's does (roadmap M4.144), where it would be an unknown word handed to the first program -- no row carries that yet (roadmap M24.106, what waits) | yes |
| `iommu.passthrough=0`, `iommu.strict=1` | What a device reads and writes goes through the IOMMU, and a mapping taken back is gone at once rather than at the next batch (REQ-PERIPHERAL-101): a device that reaches memory by DMA -- on a Thunderbolt or USB4 port of a machine taken asleep, every key in memory -- reaches only what a driver mapped for it, for as long. The first is Debian's default | both |
| `intel_iommu=on` | Intel's integrated GPU translated too: Debian's kernel (`CONFIG_INTEL_IOMMU_DEFAULT_ON_INTGPU_OFF`) leaves it in a one-to-one domain, which `iommu.passthrough=0` does not reach -- the test laptop's GPU is in group 0, `identity`, without the word (2026-12-29) --; the word sets `dmar_map_intgpu` (`intel_iommu_setup`, Linux 6.12), so it gets the domain every device gets. The line's own kernel has no such exemption: Linux 7.3 lost the switch, Intel's IOMMU is on by the kernel's own configuration (`CONFIG_INTEL_IOMMU_DEFAULT_ON`) and the GPU is translated unless `intel_iommu=igfx_off` asks otherwise (`drivers/iommu/intel/iommu.c:250@v7.3.10`), so the word says there what the kernel does unasked, and stays written out as the others are. Only Intel's driver reads the word. Its cost to the GPU is still to be measured on the test laptop (M4.99, QA's second half of measurement 0536). On AMD's machines a device behind a port facing outward (Thunderbolt, USB4) is translated without a word -- the driver gives an untrusted device `DMA` first (`amd_iommu_def_domain_type`) --, but one that can take a PASID, an integrated Radeon among them, is left in a one-to-one domain; `amd_iommu=force_isolation` is the candidate word, open until it is measured on an AMD machine (REQ-PERIPHERAL-101) | yes, by what it is for |
| `mem_encrypt=on` | Memory encrypted on an AMD processor with Secure Memory Encryption, where the firmware allows it: a reset into a thief's program, or a memory module taken out, then reads ciphertext (M4.202). The kernel's EFI stub reads the word and hands it on in the boot parameters, and `sme_enable` switches SME on where the processor has it and the firmware allows it; on every other processor, and in a virtual machine, it changes nothing (Linux 7.3.10, `drivers/firmware/efi/libstub/efi-stub-helper.c`:86-91, `arch/x86/boot/startup/sme.c`:540-556). The kernel proper has no parameter of the name and hands it to the first program's environment. With SME on, AMD's IOMMU gives no device the one-to-one domain -- an integrated Radeon is then translated as every other device (`amd_iommu_def_domain_type`) -- and amdgpu refuses Raven's graphics, which the hardware's rule [`graphics-refused-by-memory-encryption`](../warnings/graphics-refused-by-memory-encryption.md) holds for an image with a desktop or a kiosk on the screen; where the processor can encrypt memory and the firmware has it off, [`memory-readable-after-reset`](../warnings/memory-readable-after-reset.md) holds it | by the hardware's rules, where the image runs -- no machine of `atomos test` has SME |
| `efi=disable_early_pci_dma` | Before the IOMMU is on: the kernel's EFI stub clears the bus master bit of every PCI bridge as it leaves the firmware's boot services, which take down whatever DMA protection the firmware gave, so that no device behind a bridge reaches memory until the kernel set the IOMMU up and the bridge's driver lets it again. Debian's kernel leaves it to the word (`CONFIG_EFI_DISABLE_PCI_DMA` is not set). The stub says nothing of it and the kernel never reads it | on the line, and by the QEMU test (below) |
| `proc_mem.force_override=never`, or `=ptrace` where a desktop session is configured | Nothing writes through `/proc/<pid>/mem` to what a process mapped read-only — a debugger's privilege, and a way past a process's protection of its own code. Debian's kernel lets root do it. Where a desktop session is configured, the process's own tracer may (`ptrace`): a debugger writes its breakpoints there, and under `never` GDB's breakpoints are never hit ([measurement 0063](../measurements/0063-the-kernels-command-line.md), its amendment of 2026-12-30). Decided with the ptrace scope (`PtraceScope::forced_writes`), last of the line | yes, and placed at the `desktop` block where that decides it |
| `kfence.sample_interval=100`, `kfence.deferrable=1` | A sample of the kernel's allocations watched for a write past their end and a use after they were freed, cheaply enough for a machine in use; taken while the processor is awake anyway, where the kernel's own timer for it woke an idle one ten times a second, the most of anything on an idle router (the long run at ea0d39c0) | both |
| `ia32_emulation=0` | No 32-bit program runs, and no 32-bit system call is taken: a second way into the kernel that nothing an image ships uses. A container's image of 32-bit programs does not run either (Q-267) | yes |

Five of them are Debian's defaults already, and written out as the writable
layer's share is: a value somebody can read in the image they hold is worth
more than one they have to look up, and a Debian kernel whose default moved
does not move the image. What the rest cost is
[measurement 0063](../measurements/0063-the-kernels-command-line.md); what
`intel_iommu=on` and `efi=disable_early_pci_dma` do against DMA is
[measurement 0536](../measurements/0536-dma-kept-from-memory-before-and-after-the-iommu.md),
which the test laptop's figures of the GPU's cost, still outstanding, complete.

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
the three the kernel reports nowhere among them.

### Who may trace a process

Yama's ptrace scope (`kernel.yama.ptrace_scope`; the kernel's
`Documentation/admin-guide/LSM/Yama.rst`) decides who may attach to a
process, and with it read and write its memory through `/proc/<pid>/mem`.
It is one function of the configuration, `PtraceScope::of`, which the module
writes and the claims hold the machine to
([Q-577](../QUESTIONS.md), as amended on 2026-12-23):

- **`2` on every image without a desktop session**: only a process with
  `CAP_SYS_PTRACE` traces another, so that a service that is taken over
  cannot read the memory of the next one (CIS 1.5, KSPP). Nothing of a
  person's traces anything of the machine's namespace there: `gdb ./prog`
  and `strace` are refused, a kiosk's one page and a person's login without
  a desktop session included. The capability is asked in the target's user
  namespace, though, and she holds it in every namespace she makes (below):
  her tracer started inside one of hers, root in it, traces what she starts
  there -- measured on 2026-12-31 by the QEMU test `traced`: her
  `unshare --user --map-root-user strace ./prog` prints the program's calls,
  and her gdb runs it but writes no breakpoint into it,
  `proc_mem.force_override=never` refusing the write as it refuses root's.
- **`1` where the configuration has a desktop session**: a process traces
  only what it started -- its descendants -- or a process that named it its
  tracer (`PR_SET_PTRACER`), or anything in a user namespace where it holds
  `CAP_SYS_PTRACE`, as under scope `2` -- for a process of the person's,
  anything in a namespace she made (below). Scope `2` refuses
  `PTRACE_TRACEME` as well, so that `gdb ./prog`, `strace` and `rr` would
  fail even on what they start, against the terminal's rule
  ([Q-575](../QUESTIONS.md): programs started from a terminal may do
  everything the person may). The setting is the
  machine's, so the services of such a machine run under scope `1` too: none
  of the person's processes is the ancestor of one, which PID 1 starts in
  the machine's namespace or in one root owns.

**One refusal of the person's own programs stays:** under scope `1` a
debugger attaches only to a program it started. `gdb -p` of a program the
person started in another terminal is refused (`EPERM`): it is no
descendant of the debugger, and the person holds no `CAP_SYS_PTRACE` in the
machine's user namespace, where the program runs. The way that works is to
start the program under the debugger (`gdb --args <program> <arguments>`,
`strace <program>`) and make the fault happen again there;
[the manual says so](../../manual/src/guides/environments/debug-a-program.md).
A program she started inside a user namespace of her own is the kernel's
exception: there she holds the capability, and her `gdb -p` attaches to it
from any terminal of hers (below).

**The word of the command line that goes with it** (`PtraceScope::forced_writes`):
`proc_mem.force_override=ptrace` under scope `1` -- the process's own
tracer may write its breakpoints into the program's code through
`/proc/<pid>/mem`, which GDB does, and nobody else -- and `never` under
scope `2`: nobody, the tracer included
([measurement 0063](../measurements/0063-the-kernels-command-line.md), its
amendment of 2026-12-30).

**Every secret holder of the person's session is undumpable**
(`PR_SET_DUMPABLE 0`; [decision 0139](../decisions/0139-the-desktop-s-helpers-confine-themselves.md),
class T): no process of the person's attaches to it or reads its memory, its
map or its environment, whatever the scope -- Yama guards the attach alone,
not what `/proc/<pid>` gives a reader of the same account. That holds of a
holder executed in the machine's user namespace, or in one root owns, as
every holder of atomos's is (below). The compositor from its first
instruction (its program executable alone, `0711`), the clipboard history
and the Secret Service by their own call before they hold anything, and the
confined helpers by their confinement before they read a byte of their
work.

**In a user namespace of her own the person holds every capability**
(attack-r48-1). Both of Yama's scopes ask `CAP_SYS_PTRACE` in the user
namespace of the target's credentials -- for `PTRACE_TRACEME`, of the parent
in the child's -- and the kernel's check of an undumpable process asks it in
`mm->user_ns`, the namespace its program was executed in
(`security/yama/yama_lsm.c`, `__ptrace_may_access` in `kernel/ptrace.c`,
6.12). A person owns every user namespace she makes (`unshare --user`) and
holds every capability in it and in every namespace below it. So an
undumpable holder is safe from her only if its program was executed in the
machine's user namespace, or in one root owns; a program she executes
inside a namespace of her own is hers to trace and read, undumpable or not.
Measured on Debian 13's kernel 6.12 at scope `1`: a holder undumpable by
`prctl`, executed in the machine's namespace, refused a sibling's
`PTRACE_ATTACH`, `/proc/<pid>/mem` and `environ`; the same holder executed
under `unshare --user --map-current-user` was attached and its secret read
by `PTRACE_PEEKDATA`, and under `--map-root-user` its `environ` and memory
were read as well. Two kinds of holder stay the machine's. One that makes
a namespace of its own after its exec and then makes itself undumpable:
`mm->user_ns` is set at the exec, so its memory stays the machine's (the
document store, `enter` in `atomos-document-store`'s `mount.rs`). And a
program the person cannot read (the compositor's, `0711`): at its exec the
kernel moves `mm->user_ns` up to a namespace privileged over the file's
owner (`would_dump` in `fs/exec.c`), so a program of root's she cannot read
stays the machine's even when she starts it in a namespace of hers
(measured on 2026-12-31 by the QEMU test `workflows`: her debugger refused
root's `0711` copy of a holder she executed in a namespace of hers, as it
refused her holder that makes its namespace after its exec, and attached to
her own readable copy executed there). Every
secret holder atomos ships is executed in the machine's namespace -- by the
service manager, PID 1 or the person's user manager, or, a confined helper,
by the app the service manager started there -- and makes none before its
exec, so the refusals above hold for each.

The QEMU tests `traced` and `workflows` hold both sides on a running
machine: with a desktop session, the person's `gdb` stops a program it
starts at a breakpoint and `strace` prints its calls, and `gdb -p` of a
program of hers in another terminal, of a system service and of each secret
holder is refused, the compositor's and the clipboard history's
`/proc/<pid>/ns/user` being PID 1's; without one, the scope is `2` and her
`gdb` and `strace` are refused. The breaker of the namespace's condition is
in `workflows`: her `gdb` attaches to a holder she executed in a namespace
of her own, and is refused the same holder started without it.

### The blocklist

The kernel holds it: one word of its command line, `module_blacklist=`, every
name the list refuses, apart by commas, as Kbuild spells a module's name (with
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
is refused by its own name -- but where a category's every other module needs
one of it, as each of Bluetooth's needs the stack, `bluetooth`: that one alone
is on the line, and the rest are left out of the image and refused with it, as
the kernel loads no module whose symbols are not there (`simplify_symbols()`,
"Unknown symbol"). Bluetooth's 28 others would take some 230 bytes of a line every
word of the image shares; `atomos-modules`' oracle proves against the kernel's
own `modules.dep` that each needs the one named. The word is some 830 bytes of the line; the whole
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
| Bluetooth ([decision 0406](../decisions/0406-bluetooth-leaves-atomos-1-0.md)) | `bluetooth` and everything built on it: `bnep`, `hidp`, `rfcomm`, `bluetooth_6lowpan`, the kernel's virtual controller `hci_vhci`, and every controller's driver with the vendors' helpers -- `btusb`, `btintel`, `btintel_pcie`, `btbcm`, `btrtl`, `btmtk`, `btmtkuart`, `btqca`, `btrsi`, `btmrvl`, `btmrvl_sdio`, `btsdio`, `hci_uart`, `hci_nokia`, `ath3k`, `bcm203x`, `bfusb`, `bpa10x`, `bluecard_cs`, `bt3c_cs`, `dtl1_cs`. And Redpine's Wi-Fi, `rsi_91x` and `rsi_usb`, which Debian builds to need `btrsi` (`CONFIG_RSI_COEX`): every other Wi-Fi driver, a combined chip's included, needs nothing of Bluetooth's. Atomos 1.0 has no Bluetooth, for its security (the owner, 2026-12-27) |
| NVIDIA's graphics drivers | `nouveau`, `nova_core`, `nova`, the TV encoders `ch7006` and `sil164`, `typec_nvidia`, `i2c-nvidia-gpu`, `nvidiafb`, `rivafb`: atomos 1.0 supports no NVIDIA graphics ([decision 0407](../decisions/0407-no-nvidia-graphics-in-atomos-1-0.md)) |
| The HID bridges of makers' boards | `hid-cp2112`, `hid-ft260`, `hid-mcp2221`, `hid-picolcd`: a USB device that gives one's IDs would get an I2C bus, GPIO lines, an ADC or a framebuffer, and a HID interface is admitted at a locked machine ([decision 0310](../decisions/0310-new-hardware-at-a-locked-machine-gets-no-driver.md)); no supported machine has one (D-20261229-2346-2) |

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
what asks for it, before the first step runs and again on the finished tree
([packages](packages.md#pitfalls)). So no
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
`getty-static.service` -- are not unpacked ([apt](apt.md)), nor is the
target they are ordered before, `getty.target` ("Login Prompts"), with
`getty-pre.target` and the link that pulls it in: only the logins name
them in systemd 257's units, and a boot would otherwise announce the
target reached with no login there (`hardening:consoles/login-prompts`,
roadmap M4.235).

What a console carries is one declared set,
`atomos_config::expectations::CONSOLES`, each with what a person sees of
it: emergency and rescue mode -- `atomos-init`'s words on the screen and
every console the kernel writes to, the version, the units that failed
and, in emergency mode, the boot menu's step, with no login and no shell,
and on Enter the machine's start again, run by this module's drop-in
`30-atomos-message` over each mode's unit on every image in place of
`systemd-sulogin-shell` and its `sulogin`
([atomos-init](../boot/atomos-init.md)) --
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

### Only the verified image executes: IPE

The line's kernel carries the Integrity Policy Enforcement module, IPE, in
its list of security modules (`landlock,lockdown,yama,apparmor,ipe,bpf`;
[Q-578](../QUESTIONS.md), roadmap M4.9). IPE decides by what a file *is*,
not by its name. atomos's policy refuses by default and allows execution,
kernel modules and firmware only from the dm-verity volume of the image's
own root hash, whoever asks. One kernel serves every image, so every
image's kernel has it; without a policy it decides nothing. **No image
loads a policy yet**: roadmap M4.9's second part builds that, and until
then this section says what the kernel can do and what its policy will
be held to.

- **What it refuses**, measured on the line's kernel under systemd's
  own loader ([measurement 0555](../measurements/0555-ipe-on-the-line-s-kernel.md)):
  a program written after boot, in `/tmp` or in `/run`; the same program
  handed to the dynamic loader; a `#!` script there; a program written
  into a `memfd`; anonymous executable memory, by `mmap` and by
  `mprotect` alike; a module loaded from a buffer rather than a file.
  No IPE refusal was recorded in the boot of a Debian 13 system under it.
- **Where it stays off.** A machine whose configuration holds a desktop
  session, a container runtime, k3s, virtual machines or development
  environments runs what is not in the image by design (Q-578 as amended
  on 2026-12-23: decided by what the configuration contains, never by a
  kind of machine), and so, by the same rule, does one with a program
  that writes the code it runs, the kiosk's Chromium while its JIT is on:
  its image loads no policy. Today's configuration says so by `desktop`,
  by a site's `cluster` the machine is a member of (k3s, and the
  containers and virtual machines it runs) and by a kiosk's `url`; a
  kiosk's `command` and a `services` entry run under
  `MemoryDenyWriteExecute`, as every unit does, and keep nothing off
  (`atomos_config::ipe`). Development environments come into the
  configuration with their own field, and with it into that list.
- **Its limits.** A script read by its interpreter (`bash file`,
  `python3 file`) is the interpreter's reading, not an execution: IPE
  sees it only where the interpreter asks with `AT_EXECVE_CHECK` (it ran
  in 0555). atomos's policy has no rule for the initramfs
  (`boot_verified`): nothing runs from there after `switch_root`, and a
  root that reached the initramfs's file system again, in a mount
  namespace of its own, could write files there that such a rule would
  trust.
- **No seal, and the price of the db key.** IPE activates any loaded
  policy whose signature the kernel trusts and whose version is not lower
  than the active one's, of any name, and lets anyone with
  `CAP_MAC_ADMIN` turn enforcement off
  (`security/ipe/policy.c:222-243@v7.3.10`; both measured in 0555); the
  kernel's command line could say `ipe.enforce=0`, but that line is the
  signed UKI's. The kernel trusts a policy signed by any certificate in
  the machine's firmware db (below): the project's, and on a machine that
  keeps Windows or its maker's keys, Microsoft's UEFI certificates and
  the maker's. In plain words: until SELinux seals IPE's nodes, anyone
  who holds any key in that machine's db and is already root on it can
  replace atomos's policy with one that allows everything, at once and
  without a restart (measured in 0555 with a db key), and root alone can
  turn enforcement off. Whoever holds a key in the db can already start
  any system on that machine; IPE adds that it works while the machine
  runs. What ends it: the SELinux base's third block, 06-selinuxbase3,
  gives IPE's nodes in securityfs a type of their own that only PID 1's
  domain writes, at boot (roadmap M4.9).
- **The policy's place.** systemd's loader reads every `*.p7b` of
  `/etc/ipe`, `/run/ipe`, `/usr/local/lib/ipe` and `/usr/lib/ipe`, the
  first file of a name hiding the later ones (`CONF_PATHS("ipe")`,
  `src/core/ipe-setup.c@v257`), loads each and activates it. The image's
  policy cannot lie in the volume whose root hash it names, so
  `atomos-init` hands it over in `/run/ipe` from the signed UKI (0555).
  A file of the same name in `/etc/ipe` would hide the policy handed
  over, and any other policy there that the kernel trusts would be
  activated -- IPE lifted at every start after, not only until a restart
  -- and a malformed one stops the start. On atomos's images `/etc` is
  the writable layer, which is memory ([decision
  0094](../decisions/0094-one-state-model.md)), so what root writes there
  is gone before the next start's loader reads it. The second part of
  roadmap M4.9 keeps it so: nothing that outlives a start -- a configured
  mount, a pool's dataset, a layer kept on disk -- may reach an `ipe/`
  directory the loader reads, and a configuration that would is refused.
- **Two ways, each whole.** Execution only from the verified image has
  two ways, each complete on its own root of trust: IPE, by the image's
  root hash, and SELinux, by its labels (no system domain executes a type
  outside the image's). systemd's `RestrictFileSystemAccess=` is not taken
  as a third.
- **The signature.** The project's Secure Boot db key signs each image's
  policy, in the step that signs its UKI (Q-578 as the coordinator ruled
  it on 2026-12-30, option A). The kernel believes a policy signed by its
  built-in keys or by a certificate of its platform keyring, which it
  fills from the firmware's db at every start (`INTEGRITY_PLATFORM_KEYRING`,
  `LOAD_UEFI_KEYS`, `IPE_POLICY_SIG_PLATFORM_KEYRING`; roadmap M24.14 as
  amended). Of the kernel's checks, IPE alone grants anything by that
  keyring: a module's signature is checked against the built-in keys,
  the release's module certificate
  (`kernel/module/signing.c:64-67@v7.3.10`; a module signed by the db key
  was refused in 0555), dm-verity's root-hash signatures are held off it
  (`DM_VERITY_VERIFY_ROOTHASH_SIG_PLATFORM_KEYRING` not built), kexec is
  not built, and a BPF program's signature checked against it only
  narrows what the program may bind
  (`kernel/bpf/verifier.c:19194-19199@v7.3.10`). No secondary keyring is built, and no policy is built
  into the kernel, since each image's policy names that image's root
  hash. The trust properties that `DM_VERITY_VERIFY_ROOTHASH_SIG` and
  `FS_VERITY` select (`security/ipe/Kconfig:13-15`),
  `IPE_PROP_DM_VERITY_SIGNATURE`, `IPE_PROP_FS_VERITY` and
  `IPE_PROP_FS_VERITY_BUILTIN_SIG`, are read by no rule of atomos's.

### Stopped with the machine

Two of systemd's sockets, as Debian's package enables them, start early and
without systemd's default dependencies: `systemd-bootctl.socket` and
`systemd-sysext.socket`. Nothing stopped them as the machine stopped, so a
start of either still queued when a reboot came in a first start was made
with the machine half stopped -- the test kit's judgement of a stop found
both (docs/boot/testd.md, "Its stops"; roadmap M0.605). Each gets the pair
an early unit of atomos's own has, `Conflicts=` and `Before=shutdown.target`,
in a drop-in of the image's, `15-atomos-stopped.conf`: the stop's
transaction cancels a start still to come. Nothing asks either socket once
the machine stops. Both are claimed (`hardening:stopped_with_the_machine/<unit>`),
in `atomos_config::expectations`'s `STOPPED_WITH_THE_MACHINE`, the table
this module writes from.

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

**What each of its programs may do** is written from the program's
manifest, as its unit is, and laid beside the unit at
`/usr/share/doc/atomos/rights/<program>.md` ([decision
0411](../decisions/0411-rights-and-separation-of-every-program-as-one.md)):
[`atomos-apparmor-profiles`](../rights/atomos-apparmor-profiles.md).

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
derived, never measured by hand: the unit builder computes the score
systemd 257 gives the unit's directives -- its table of weights and its
reading of each directive taken from systemd's own source -- and writes it
into the unit as `X-AtomosExposure=`; for a packaged daemon the hardening
drop-in carries the score of the package's unit with the drop-in over it.
There is no room above the score: a systemd update that moves a weight
fails the oracle test that scores every example's units with
`systemd-analyze security` and compares, at build, not on a running machine. And
a ceiling that rises is seen: every ceiling an example's unit says stands in
one committed table, `crates/atomos-modules/tests/golden/hardening/ceilings.txt`,
beside the checks of systemd's its grants leave open beyond the baseline's
own, so that a change that widens a unit changes its row and names there the
check its grant opened, read in the review. Where a requirement bounds a
unit absolutely -- the keyring's and its early half's 1.2 (REQ-VAULT-257),
the serial line's password agent's 1.6 (REQ-MODULE-140), Unbound's 1.9
(REQ-MODULE-148), the scan service's 2.0 (SC-18) -- a test holds the
ceiling the unit says to that bound.

Every unit is held one of three ways, and `atomos_config::expectations::holding`
says which, as the running machine's claim does:

1. **Under its ceiling**, the one its unit says (`X-AtomosExposure=`), which
   the unit's own claim holds it to where it has one.
2. **As its package ships it**, named in `AS_SHIPPED` with its reason (Q-091).
3. **Excepted** from the baseline whole, by a grant of CONTRIBUTING §15.

A packaged daemon's row -- each of `AS_SHIPPED`, and each unit under a
ceiling whose program a package ships -- cites its dated research in
`RESEARCHED`: the module page whose "Cut to atomos" section read the
package's sources (CONTRIBUTING §12e), its **Checked:** date, and the day it
is due again, half a year on. The crate's tests hold each row to its page's
date and fail once the day due has passed (STD-SEC-34).

A unit that is none of them fails `hardening:exposure/every_unit_held` on the
running machine, and -- for the units atomos's modules write -- the in-process
test over every example before any machine runs.

## AppArmor

Every process belongs to one class of the confinement architecture, and each
class has one owner of its policy ([Q-576](../QUESTIONS.md), roadmap M4.9;
[CONTRIBUTING §12](../../CONTRIBUTING.md#apparmor-holds-what-a-unit-cannot-say-finer-one-owner-per-class)):

| Class | What it is | Its walls | AppArmor's part |
| --- | --- | --- | --- |
| S | a system service | its unit's (§12's baseline and its grants) | a profile compiled from its manifest and its trace |
| T | a trusted service of a person's session: the compositor, the greeter, the session's manager, the shell's parts, the login stack's holder of a session's console | its unit's | a profile from the same compiler with what its session holds |
| A | an app or a helper: a browser, a program the launcher starts | the atomos sandbox: namespaces, Landlock, seccomp, the bus's filter (M22.3) | one coarse backstop at exec, no file list |
| U | the person | the person's account | none |

Each layer decides what it alone can decide, and the profile only what no
other layer decides finer:

| Layer | Decides | Written from |
| --- | --- | --- |
| The unit | the user, namespaces, what of the file system is seen and written, the system calls, the devices, the address families, the addresses | the manifest ([decision 0323](../decisions/0323-one-description-per-program-on-systemd.md)) |
| The profile | each file read, mapped and executed beyond what `ProtectSystem=strict` leaves readable; the capabilities; the families and socket types; mounting; another process read; signals -- across every exec | the same manifest, and a trace of the program |
| The file system | who may connect to a local socket by its path: by its file's mode and the unit's groups -- the profile names the socket's path, which AppArmor asks as a write, where the trace saw the program connect | the manifest's groups |
| Nobody, yet | who may connect to an abstract socket, which has no file: kernel 6.12's AppArmor mediates no local socket, and a service in the machine's own network namespace -- the resolver, the DHCP server, ingress, the time server -- reaches every abstract socket there; only a unit's own network namespace holds one | -- |
| The bus | who may send what to whom on it | `atomos-bus-policy` |

A profile says the last two in a rule each (`unix,` for the operations on
its sockets and their peers, `dbus,`), so that a reader sees they are
decided elsewhere and AppArmor never decides them twice.

### How a profile is compiled

`atomos_program_manifest::Profile` compiles a system service's profile from
its manifest, rule by rule, each group under the field it comes from:

| The manifest | The profile |
| --- | --- |
| every program | the loader's cache and the libraries, mapped; `/dev/null`, `zero`, `full`, `random`, `urandom`; the journal's stream it is handed, which it writes on and never makes |
| its program and each command its manager runs (`ExecStart=` and the others) | each, mapped, as the manifest names it -- the kernel judges the path a link leads to (`/bin/sh` is `/usr/bin/dash`), which the trace sees, as resolving the link at build would read the image beyond what the installing step declares |
| `StateDirectory=`, `RuntimeDirectory=` | read, written and locked; a user of the moment's state under `/var/lib/private` |
| `ConfigurationDirectory=`, `ReadOnlyPaths=`, what it is shown of `/run` | read |
| `ReadWritePaths=` | read, written and locked |
| its credentials | read, where systemd puts them |
| `WorkingDirectory=`, `EnvironmentFile=` | nothing: the manager enters and reads them before the exec the profile takes hold at |
| `PrivateTmp=`, `/dev/shm` | its own files there |
| `DeviceAllow=` | each node, or each node of the class, with its access; an update slot's link, which the profile cannot follow before the machine runs, as every partition of a disk the machine may start from -- which of them is the slot, the unit's `DeviceAllow=` holds: the one rule a profile allows beyond its unit |
| `Type=notify`, a store of descriptors | `/run/systemd/notify`, written |
| its unit's `ExecCondition=` and its socket unit | each condition's program, mapped; each socket handed it, by its family and type |
| `CapabilityBoundingSet=` | the same capabilities, exactly |
| `RestrictAddressFamilies=` | each family, with the socket types its protocols use; raw sockets of IP only with `CAP_NET_RAW` |
| a mount in its own namespace, directly beneath the directory its manifest names (`Mounting::OwnNamespace { beneath }`) | `mount fstype=zfs -> <beneath>/*/`, `umount <beneath>/*/` -- a mount point there and nowhere else: the namespace holds systemd's walls too (`ProtectSystem=strict`'s read-only binds), which a mount elsewhere could cover or an unmount take away, and a service that mounts holds `CAP_SYS_ADMIN`, so the profile is the one layer that bounds it |
| what no mount of its own namespace holds, which a program in a PID namespace or a `/run` of its own reaches (`Disconnected`: systemd's programs ask its kind as they end) | `flags=(attach_disconnected, attach_disconnected.path=/atomos-disconnected)` and `/atomos-disconnected r,`: such names attached beneath one place of no file, which no other rule grants, and read there alone -- never beneath `/`, where one could be taken for a real name; refused at compile for a program in no walls of its own (the coordinator's ruling of 2026-12-30 14:55) |
| others' processes, where its unit shows them (`ProtectProc=` left out) | `ptrace (read)` and their `/proc` |
| everything else | its own `/proc` alone; signals from its manager and among its own processes; being read by a process whose own profile lets it read others (`ptrace (readby)`: AppArmor asks both, and the reader's decides) |
| its trace | each file it was seen to read, each program it was seen to execute, under the same profile, and each socket it was seen to connect to |

Nothing of it is written by hand, and its property test holds that a
profile allows no more than the manifest and the trace: no write its unit
does not allow, no read the manifest, the trace or every program's start
does not name, no execution its trace did not see, no capability outside
its bounding set, no family outside its unit's, no other process read
where its unit hides them. A path is said as itself --
in quotes, each character of AppArmor's patterns escaped, where it holds one
--, and one the kernel would judge otherwise -- not absolute, a control
character, a `.` or `..` step -- refuses the service at build,
naming it. The policy is written against AppArmor's ABI 4.0, so
that a newer kernel mediates nothing more by surprise.

A profile is named as its unit is, for the unit to attach
(`AppArmorProfile=`, without `-`), never attached by the path of its
program: `atomos-time` runs under five units with five manifests,
`atomos-update` under some fifteen, and `/usr/bin/sh` under many, and an
attachment by path would carry one unit's profile into every other, and
onto a person who runs the program by hand. Attached so, no system service
ever runs unconfined: a unit whose profile is not loaded does not start --
systemd refuses the exec of an `AppArmorProfile=` without `-`. That this
never leaves a machine unreachable holds by three things before the first
unit is attached (the coordinator's ruling of 2026-12-29, [decision
0323](../decisions/0323-one-description-per-program-on-systemd.md)): the
profiles are loaded by the image's own parser for the image's own kernel,
both laid in one image, and a claim on every image says every profile a
unit names is loaded; a machine on trial after an update whose service does
not start falls back to the version before, shown once in QEMU; and a
breaker unloads a profile, its unit stops, and the message names the
profile. Each unit is ordered after the one loader of the enforced
profiles, a claim with its breaker holding that order (STD-SEC-77);
Debian's `apparmor.service`, which loads every file of the directory, is
not unpacked.

The unit builder lays the profile of every system service whose profile
is enforced, and of no other, beside its unit, under `/etc/apparmor.d`,
named as the unit is: a profile no loader loads confines nothing (the
coordinator's ruling of 2026-12-31 02:11 on simpler-r31-3; roadmap M4.334);
the files Debian's packages ship there stay out of every image, by the
package manager's filters (`apt`).
Only a service with a manifest gets a profile: the daemons the image runs
from their packages' own units -- ssh, dbus, journald, logind, udevd,
hostnamed, NetworkManager, wpa_supplicant, zed, smartd -- get theirs with
their manifests (roadmap M4.290). AppArmor 4.1's parser takes every
profile of four examples' images, in 30 to 75 ms of one processor per image
on a build machine ([measurement 0510](../measurements/0510-compiling-the-system-services-apparmor-profiles.md));
inside a test guest at boot, compiled and loaded as root, a desktop's 21
take 164 to 516 ms and a router's 42 from 426 ms to 2.1 s ([measurement
0526](../measurements/0526-loading-the-system-services-apparmor-profiles-at-boot.md)).

What the service does that its manifest does not say -- the libraries' own
files, the time zone, the name service -- the record of observed reach
says (`crates/atomos-modules/data/observed-reach.tsv`,
`atomos_modules::systemd::reach`): taken in the QEMU tier, the pinned
parser inside the test guest and the enforced profiles loaded in complain
mode by the test daemon without the rules the record gives them, so that
the trace sees every row again, checked in as data from which the
compiler reads it; a run that blesses writes the machine's rows exactly as
seen, and the QEMU tier's test fails on a new access, on a row its trace
no longer sees and on a program it saw nothing of. What no test guest can
show -- a path that needs a fault, hardware or a state the guests do not
have -- stands beside it kept by hand, each row with why
(`crates/atomos-modules/data/observed-reach-kept.tsv`), until a trace sees
it. A row says the program of its kind -- a template's instance as
`<name>@` with `%i`, a pool's upkeep unit as `atomos-<word>-%Z` with `%Z`
--, the access, what it reached, the trace that saw it and the machine it
ran on; no row that grants names the guest's own PCI slots, which a
manifest says by their kind. The readers of the record and of the reach
kept by hand are fuzzed (`read_observed_reach`: a row read writes a line
that reads back as that row alone). SELinux's generator reads the same
record, so that no program's reach is traced twice. No parser runs on a
host, neither in a test nor in the build (CONTRIBUTING section 15). No
profile is enforced on any image before its trace is whole and the
workflows of its service pass under it. These, the units' attachment and
the claims' turn from debt to held are the rest of roadmap M4.9. Debian's
profiles that only name a program (`flags=(unconfined)`) are not shipped;
the container host's unit (§15.17) has no profile, as every wall of its
baseline is lifted by the owner's grant and each container carries
containerd's own.

### Enforced profiles

A manifest says its profile is enforced (`ProgramManifest::apparmor`,
`Enforcement::Enforced`; the default, `Unprofiled`, lays no profile and
attaches none), which only a unit `ENFORCED` names may say: a unit by its
name, or each pool's unit of a kind of its upkeep
(`atomos_config::expectations::Enforced::EachPool`), never by a pool's
name. The first is the ARC's sizing, `atomos-zfs-arc`, on every machine
with a pool: its trace is whole -- the share it reads -- and it writes the
one parameter its unit lets it (the coordinator's ruling of 2026-12-29 on
block apparmorenforced). The device vault's two units follow, wherever a
pool keeps the device vault: `atomos-device-vault-record`, which reads its
pool's record through libzfs -- `/dev/zfs` and what libzfs reads of the
module beside it, the grant of `Device::Zfs` -- and tells the keyring at its
one socket, and `atomos-device-vault-kept`, the gate that asks there; each
runs under its profile from its first start, with no debt row
(D-20261225-0413-3). The atomos Network Manager follows, wherever it owns
the links (decision 0338's preview): it holds `CAP_NET_ADMIN` and reads what
strangers send, so it gets no debt row (the coordinator's ruling of
2026-12-30). The waiter that reaches the target of the clock synchronised,
`atomos-time-synchronised`, follows on every machine: a unit that came
after the rule that a new unit brings its own profile (D-20261230-0038-3,
the coordinator's ruling of 2026-12-31 on block timeinterface), which asks the time service's
interface over a local socket and does nothing else -- its profile, compiled
from its manifest, grants its program, the libraries, local sockets and its
own temporary files, no capability and nothing traced; as every machine
runs it, every image carries the parser. The Network Manager's trace was
taken in QEMU on the preview's router, its profile loaded in complain mode
by its own loader, over every claim and every breaker -- its start and stop, its links, addresses and routes, a card
let go of by its driver and given back, another's change to its links --
and showed reads alone beyond what its manifest said: the accounts its
callers' scopes are by, OpenSSL's configuration, and what the kernel says
of the cards, under paths that name the machine's own slots. Each is said
in its manifest (decision 0411), the device tree whole, never one
machine's slots; so is the ruleset `ExplainPacket` reads, which an
operator's test of the preview's router asks. The updater's wait for the
moment a machine starts again (M9.63) follows, wherever an administrator
signs versions for it (the coordinator's ruling of 2027-01-01: its own
profile, no debt row): it reads logind on the system bus as an account
of its own, and its manifest says what else it reads -- the reasons the
updater left, the update's settings and the peak of its own memory -- so
that its profile grants nothing more; the restart's QEMU test sees it
confined, enforced, and fails on any refusal of it. The unit that puts a
desktop's consoles back on its screen as a failure halts the machine,
`atomos-consoles-halted`, follows too (decision 0269 point 3; block
unitwalls2): it opens the first framebuffer to write and maps the
consoles to it, and its trace is what it did as a desktop halted with its
profile in complain mode. It runs only as the machine halts; the one
loader loads its profile at the start, beside the other enforced
profiles, or, where no other enforced unit started the loader before, as
the halt starts the unit, and the shutdown waits for the loader as it
waits for the unit (decision 0152 point 2 as amended 2026-12-31): a
loader whose start the shutdown cancelled would leave the unit's profile
unloaded, and systemd would refuse the unit. No running machine's claim asks its
profile loaded -- broken there, the unit started again would put the
consoles on a person's screen --; the halting desktop's QEMU claim runs it
under its profile, enforced, with nothing refused, and its breaker takes
the framebuffer out of the profile, the firmware's logo then standing to
the halt. Its trace and proof are those of the halts the three halting
units make -- the barrier at `sysinit`, the early key before the local
filesystems, the early datasets' key before their mounts -- all before the
pool's datasets are mounted. That is enough: the unit and its loader need
only the image's verity root, `/dev` and `securityfs` (the parser runs
`--skip-cache` and writes nothing), so a disk gone read-only or a pool
that will not export as the machine goes down changes nothing they do
(decision 0269 point 3 as amended 2026-12-30, the coordinator's ruling of
2026-12-30 14:45). The resolver's front of DNS over TLS,
`atomos-resolver-tls`, follows wherever a machine serves
DNS over TLS (Q-634): its profile was built before D-20270101-0213,
which keeps it, and it has no debt row; it reads what strangers send on
port 853. Its profile is its manifest's -- its program, its credentials,
the sockets its socket unit hands it, `AF_INET` to reach Unbound on the
loopback and `AF_NETLINK` for the kernel's sockets' diagnostics, no
capability, no write beyond its own temporary file systems -- with the
two files it reads said in its manifest (decision 0411): the account
database, which it finds Unbound's uid in and does not start without,
and OpenSSL's configuration. For such a unit the unit builder writes:

- `AppArmorProfile=<name>`, without `-`, in its `[Service]`, and
  `Wants=` and `After=` the one loader of the enforced profiles.

The hardening module lays that loader, `atomos-apparmor-profiles.service`,
by a step of its own, on every machine where a unit is enforced
(`atomos_config::expectations::enforced_on`) and on no other: one unit and
one run of the parser for every enforced profile of the machine, whatever
their number (the coordinator's ruling of 2026-12-30 on simpler-r31 E2;
[measurement 0558](../measurements/0558-one-loader-for-every-enforced-apparmor-profile.md)),
where a loader for each profile, `atomos-profile@<name>.service` until
then, cost a parser's start and a unit's set-up apiece
([measurement 0543](../measurements/0543-loading-an-enforced-profile-at-boot-in-pairs.md)).
Its one command is `apparmor_parser --replace --skip-cache --` and every
enforced profile's file, in the order of their names; it runs once as root
with `CAP_MAC_ADMIN` alone and the baseline's walls, reading the profiles
and the ABI they name and writing the kernel's policy alone
(`Root::Policy`, `Capability::LoadConfinement`), early, weighed to the
kernel's killer as the clock's layer, the lowest of the base, ordered
before each service by the service's own `After=` alone, within 30 s. A
shutdown waits for it (`AtShutdown::Awaited`): in systemd's own
`system.slice`, beside no layer, ordered before `shutdown.target` and in
conflict with nothing, so that a halt never stops it ahead of the start
of `atomos-consoles-halted.service` it has queued, whose profile it loads
on a desktop (decision 0152 point 2 as amended 2026-12-31, the
coordinator's ruling of 2026-12-30 14:45). The
profiles are compiled at boot by the image's own parser for the image's
own kernel -- never on a host, nor at build (the ruling of 09:55). A
profile the parser refuses is not loaded and fails the loader; the parser
loads the others all the same, and systemd refuses the start of the unit
whose profile is missing (`status=231/APPARMOR`), naming the profile --
never unconfined -- while every other enforced unit starts under its own.
A version on trial whose unit fails so falls back to the version before.
Each unit wants the loader rather than requiring it: a restart of the
loader, which a claim's mending asks, restarts none of them, the device
vault's two, started once a boot, among them. A pool's upkeep units its
timers start -- its scrub, its trim, the check of its devices and the
watch of its room -- are enforced too, and their profiles loaded at every
start, not at their first run: the ARC's sizing unit, enforced wherever a
pool is and started at boot, starts the one loader before any timer fires
(roadmap M4.334, M19.76). Their claims are mended by the loader alone,
never by a start of the unit, which waits for its timer. An enforced unit
started on demand alone -- the restart's wait, which nothing starts until
a version is written -- pulls the loader in by its own start, which loads
its profile once, just before its first run: no boot runs the parser for
it, and without its profile loaded its start fails, closed (the
coordinator's ruling of 2027-01-01). Its claims start the loader
themselves, never the unit ([below](#tests)).

The build refuses an enforced manifest whose program has no profile of its
own (not a system service) or whose unit the claims do not hold enforced
(`atomos_config::expectations::ENFORCED`, the one list the claims and the
package's install read), any unit but the loader that names the parser in
a command -- by its path, or by its name to a shell --, a second loader (any
by another name than `atomos-apparmor-profiles`, the one file a machine
can hold it in), a loader that runs anything else, and `CAP_MAC_ADMIN` held
by any program but the loader or the loader holding anything beside it.
A unit that joins `ENFORCED` is loaded by the one loader by that alone and
brings no loader of its own, which the build would refuse as a second one.
D-20261230-1133, as amended on 2026-12-30, let three named units join
ahead of the one loader with a loader each: routeleak's
`atomos-node-overlap` and netimage's `atomos-network-manager`, both
folded into the one loader by this block, which landed after them; and
podtasks' `atomos-pod-tasks`, which, landing after this block, folds into
it in the same way. unitwalls2's `atomos-consoles-halted`, let in with a
loader of its own by the coordinator's ruling of 2026-12-30 14:45, is
folded too, its loader's place at a shutdown taken by the one loader's. A test holds that every name of the list an
image lays is one the image's configuration enforces, so that its profile
is loaded: `enforced_on` is written by hand, unit by unit, and the
observer was once missed by it.
The image carries the parser where a
unit is enforced -- every machine, for the waiter of the clock
synchronised -- and on every member of a cluster
(`atomos_config::expectations::parser_on`) -- since the status agent every
machine runs, `atomos-node-status`, is enforced (decision 0302; the
coordinator's ruling of 2026-12-30 that a new unit brings its own profile,
never a row of `UNPROFILED`), that is every machine, and so is the loader:
the hardening module installs
`AppArmor`'s package there, and dpkg unpacks exactly the parser, the ABI and the functions its
maintainer script reads (`apt`, "What dpkg leaves out"; held by a test of
real dpkg). The recipe from AppArmor's release replaces the package with
the package path (roadmap M24.29).

The parser has a second runner: on a cluster's member, k3s's containerd
runs it by the `PATH` from inside k3s, to load the one profile it gives
every container, `cri-containerd.apparmor.d`. Where the parser is not on a
node, containerd runs every container unconfined and starts no pod that asks
for `RuntimeDefault` ([measurement
0400](../measurements/0400-workloads-confined-in-k3s.md)), so it is on every
member alike, pooled or not, whether or not a unit of the member's is
enforced (the coordinator's ruling of 2026-12-30; REQ-SEC-150; the per-pod
claim is roadmap M4.97's). A QEMU test starts a pod that asks for
`RuntimeDefault` on a member, reads its process's label --
`cri-containerd.apparmor.d (enforce)` -- and finds no profile in the
kernel's policy but the image's enforced ones and containerd's. An enforced unit is confined, so it is
no debt row of `UNPROFILED`, and `every_process_profiled` counts its
processes as it counts every `(enforce)` label.

One profile's load is the parser's compile of one file: for the ARC's,
60 to 273 ms of one processor, ended seconds before the unit, which waits
for the kernel's modules ([measurement
0543](../measurements/0543-loading-an-enforced-profile-at-boot-in-pairs.md),
paired boots). The full set of a
machine's system services is not loaded so before it is enforced: a
router's 42 cost 426 ms to 2.1 s ([measurement
0526](../measurements/0526-loading-the-system-services-apparmor-profiles-at-boot.md)),
so the full set waits for a cache bound to the verified image, or for
loading beside the units that do not wait (roadmap M4.9).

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
  debugger when it needs one, and `1`, where a desktop session is configured,
  the person's debugger what it starts ([below](#who-may-trace-a-process)).
- **`kernel.yama.ptrace_scope=2` with a desktop session**: it refuses
  `PTRACE_TRACEME` too, so that `gdb ./prog`, `strace` and `rr` fail for
  every developer, against the terminal's rule (Q-575).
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
- **`hash_pointers=always`**: decided again for the line's own kernel,
  Linux 7.3, which has the word (since 6.17): its default, `auto`, hashes
  every pointer the kernel prints unless `slub_debug` is on
  (`hash_pointers_finalize`, `lib/vsprintf.c:2326-2341@v7.3.10`), and no
  image turns `slub_debug` on (above), so `always` would change nothing;
  `kernel.kptr_restrict=2` hides the pointers besides (roadmap M24.106).
- **`cfi=kcfi`**: control-flow integrity, which the line's kernel, built by
  Clang, does not build yet: kCFI stays off until an OpenZFS release
  carries PR #19562, without which ZFS's module fails its checks
  (`crates/atomos-base-line/data/recipes/linux.yaml`); the word chooses
  between kCFI and FineIBT only once it is built.
- **`vdso32=0`**: against a 32-bit vDSO at a fixed address, which only
  `COMPAT_VDSO` makes; the line's kernel runs no 32-bit program
  (`CONFIG_IA32_EMULATION` off, D-20261223-0229-3), so it has no 32-bit
  vDSO at all.

## Tests

| Claim | Level | What is asked | What it proves |
| --- | --- | --- | --- |
| `hardening:syncookies`, `rp_filter/…`, `arp_filter/…`, `redirects/accept`, `redirects/send`, `redirects/secure`, `source_route`, `source_route/default`, `martians`, `martians/default`, `icmp/…`, `aslr`, `kptr`, `dmesg`, `ipv6/…`, `ptrace`, `core_dumps`, `core_dumps/setuid`, `ldisc_autoload`, `kexec`, `io_uring`, `panic/reboots`, `sysrq`, `bpf/…`, `perf`, `protected/…`, `tiocsti`, `userfaultfd` | L3 | The setting under `/proc/sys` on the running machine, read by the test daemon (`kernel-setting`) | The kernel is running with the value, not only a file asking for it -- the whole value, word by word, never a part of it. Thirty-five claims, one per key marked claimed above |
| `hardening:redirects/accept/everywhere`, `redirects/send/everywhere`, `redirects/secure/everywhere` | L3 | `net.ipv4.conf.*.<direction>_redirects` under `/proc/sys`, every interface's (`kernel-setting`), is `0`; a name that matches no interface fails | No interface accepts, sends or trusts a redirect -- `lo` and the card included, which `all` alone left at `1`. Broken on the last interface the name matches |
| `hardening:ip_forward` | L3 | `net.ipv4.ip_forward` under `/proc/sys` (`kernel-setting`) is `1` with a provider network and `0` without | Forwarding follows the role -- the negative half is the one that catches a router nobody asked for |
| `hardening:modules/signed_only` | L2 | `/sys/module/module/parameters/sig_enforce` says `Y` | The kernel enforces module signatures |
| `hardening:modules/lockdown` | L2 | `/sys/kernel/security/lockdown` brackets `[integrity]` | The kernel is in integrity lockdown |
| `hardening:kernel/init_on_alloc`, `kernel/init_on_free` | L2 | This boot's kernel log, `journalctl --dmesg --boot`, says `heap alloc:on` and `heap free:on` after `mem auto-init:` | The kernel wipes memory both ways — said by the kernel as it set itself up, which a word it did not understand would not make it say. None of the claims of a word reads `/proc/cmdline`, which keeps such a word as faithfully as any other |
| `hardening:kernel/slab_nomerge` | L3 | `find /sys/kernel/slab -maxdepth 1 -type l` finds no link | No cache was merged into another: a merged one is a link to the one it went into |
| `hardening:kernel/page_alloc_shuffle` | L2 | `/sys/module/page_alloc/parameters/shuffle` is `Y` | The kernel shuffles its free pages |
| `hardening:kernel/vsyscall` | L3 | A process's map, `cat /proc/self/maps`, has no `[vsyscall]` | No page of code at a fixed address |
| `hardening:kernel/iommu_translated`, `kernel/iommu_strict` | L2 | This boot's kernel log says `Default domain type: Translated` and `TLB invalidation policy: strict mode` | Devices go through the IOMMU by default, and what is taken back from them is gone at once -- said by the kernel whether or not it found an IOMMU, so asked of the devices too (next) |
| `hardening:kernel/devices_translated` | L3 | The test daemon's `devices-translated`: an IOMMU in `/sys/class/iommu`, every PCI device in a group -- a host bridge and an IOMMU's own function apart --, each group's domain `DMA`, never `identity` or the lazy `DMA-FQ` | The IOMMU translates every device, Intel's integrated GPU and AMD's devices that take a PASID among them, strictly. A virtual machine with no IOMMU holds it, named so: what its devices reach is its host's. What the firmware did before the kernel is the posture's to say (REQ-PERIPHERAL-103), not this claim's. Its judgement is shown able to fail by the daemon's tests, over the groups the kernel made on the test laptop and on QEMU (measurement 0536), and the kernel's groups by the QEMU test below |
| `hardening:kernel/proc_mem` | L3 | `dd` writes one byte through its shell's `/proc/$$/mem` into the first page the shell mapped read-only, and says `Input/output error` | A forced write by a process that is not the tracer is refused, under `never` and `ptrace` alike — which Debian's own kernel lets through. Placed at the `desktop` block where that chose `ptrace`; the word itself is asked by `hardening:kernel/command_line` |
| `hardening:kernel/ia32` | L3 | A static 32-bit program of 93 bytes that only exits, written to a filesystem of the claim's own -- every one the machine writes to is `noexec` -- and started by `bash`, which says `Exec format error` | The kernel refuses a 32-bit program. `bash` rather than a shell that would run the refused file as a script, in the C locale, so that the words are the same on every machine |
| `hardening:kernel/command_line` | L2 | Every word above is the last of its name on `/proc/cmdline`, its quotes taken off as the kernel takes them, read by `sh` word by word | The kernel was given the image's hardening, and nothing after it took a word of it back ([decision 0102](../decisions/0102-the-image-s-own-command-line.md)). The one claim that reads the line, beside those that ask what the kernel made of each word -- and the only one of `randomize_kstack_offset=on`, `hardened_usercopy=1` and `efi=disable_early_pci_dma` on a running machine. A quoted value that holds a word of the image's fails it: the safe side of a reading by words |
| `hardening:memory_overwrite_requested` | L2 | The test daemon's `memory-overwrite-requested`: the TCG Memory Overwrite Request's byte in efivarfs (`MemoryOverwriteRequestControl`) has its bit 0, `ClearMemory`, and its bit 4, `DisableAutoDetect`, set; a firmware that keeps no request makes it the firmware's own question, `elsewhere`, naming the firmware. Never broken on a running machine: the request's efivarfs file is immutable, its one writer, atomos-init, lays the flag again after its write and is gone once systemd runs, and the image carries no other program that lifts the flag nor a writer of the variable; the test daemon's tests show a cleared request, the kernel's `0x01`, or one of another size, failing it | The firmware is asked to overwrite all memory before the start that follows this one's end, so that a reset of a machine nobody can log in to does not hand its memory -- its keys among it -- to the system started next (PC Client Platform Reset Attack Mitigation 1.2, section 2): the kernel sets the request at every start (`CONFIG_RESET_ATTACK_MITIGATION`), `0x01`, with `DisableAutoDetect` clear, so that a firmware that detects an orderly stop may skip the overwrite; atomos-init writes `0x11` over it once at every start, before systemd, so that an orderly stop that leaves a secret in memory is overwritten too; and nothing of atomos clears it, an orderly stop's included: a departure from section 4.1.3, since memory is not proven free of secrets at a stop ([decision 0250](../decisions/0250-crash-evidence-in-the-firmware-s-store-read-into-the-journal.md), amended 2026-12-31; roadmap M4.332; [measurement 0583](../measurements/0583-the-firmware-s-overwrite-of-memory-at-a-restart-and-a-power-on.md)) |
| `hardening:kernel/kfence` | L2 | `/sys/module/kfence/parameters/sample_interval` is `100` | KFENCE samples. The one word a running machine can change, so the one with a breaker: sampling stopped, and started again |
| `hardening:kernel/kfence_deferrable` | L2 | `/sys/module/kfence/parameters/deferrable` is `Y` | KFENCE takes its sample while the processor is awake anyway, and wakes no idle one for it. Set at boot alone, so not broken on a running machine |
| `hardening:modules/blocked` | L2 | `/sys/module/kernel/parameters/module_blacklist` (root's alone to read) is every name the list refuses, each as Kbuild spells it | The kernel refuses every blocked module by its name. Set as it boots alone, so not broken on a running machine; the testkit's guest boots without the word and loads the module (below) |
| `hardening:not_shipped/protocols`, `/firewire`, `/filesystems`, `/test_drivers`, `/iscsi`, `/bluetooth`, `/nvidia`, `/hid_bridges` | L2 | No file of `dccp`, `firewire-core`, `hfsplus`, `vivid`, `iscsi_tcp`, `bluetooth`, `nouveau` or `hid-cp2112` in the running kernel's tree, and `modprobe --config=/dev/null --show-depends` says each is not found | Each category is not shipped ([kernel](kernel.md#no-module-that-is-blocked-and-none-that-needs-one)) |
| `hardening:modules/needs_met` | L2 | Every module of the running kernel's tree finds each module its `.modinfo` names, in the tree or built in | Leaving the blocked modules out broke nothing |
| `hardening:filesystems/udf_read_only` | L3 | The daemon writes an image laid out as Windows' installation media are -- UDF 1.02 behind an ISO 9660 bridge, its partition read-only, `autorun.inf` and a `sources/install.wim` of 5 GiB less 8 KiB, sparse -- to the directory the claim names, `/run`, and `mount --read-write -t udf -o loop` it: refused as write-protected. `mount --read-only`: mounted as `udf`, `ro` in `mountinfo`, the ISO 9660 note not shown, `autorun.inf` as written, `install.wim` of its size, nought at its start and its last block past 4 GiB as written. Unmounted -- every mount left there undone, the kernel's table read for it -- and the files taken away. Broken by a `blacklist udf` line in `modprobe.d`, which the mount's request for the alias `fs-udf` meets with no module and no program run, and the driver taken out | The kernel loads UDF, mounts it read-only and refuses a read-only medium read and written |
| `hardening:filesystems/udisks_udf_read_only` | L2 | `/etc/udisks2/mount_options.conf` is the module's text, whole -- `[defaults]` without `rw`, UDF's `ro`, UDF's lists under every other signature, the writable lists -- so a line allowing `rw` again anywhere in it fails the claim | udisks is told to mount UDF read-only and to refuse `rw`, on every machine whose `packages` name `udisks2` -- claimed there, at that line, and on no other; what udisks does with it is measurement 0153's and the module's test's |
| `hardening:graphics_device/cards_for_no_person` | L2 | `/etc/udev/rules.d/72-atomos-graphics-device.rules` is the module's text, whole: the `uaccess` tag taken off every `card[0-9]*` of the `drm` subsystem | No person's process is granted a graphics card's primary node (decision 0293, rule 1); that one is refused it is the desktop machine's QEMU test's, with a person in front |
| `hardening:blocked/not_squashfs` | L2 | `modprobe --showconfig` works and has no `install` or `blacklist` line for `squashfs` -- none of a package's: the kernel's own list leaves it out, as `hardening:modules/blocked` holds. Not a dry run: for a loaded module — and the root filesystem is a squashfs — that prints nothing whatever is configured | The image stays mountable |
| `hardening:generator_masked/systemd-ssh-generator`, `/systemd-debug-generator`, `/systemd-fstab-generator`, `/systemd-getty-generator` | L2 | `/etc/systemd/system-generators/<name>` is a link to `/dev/null` | systemd runs none of the four ([decision 0337](../decisions/0337-what-a-machine-takes-from-outside-its-image.md)). Broken by the link pointed elsewhere |
| `hardening:consoles/logind-file` | L1 | `/etc/systemd/logind.conf.d/atomos-consoles.conf` says `NAutoVTs=0` and `ReserveVT=0` | logind is told to start no login on a virtual terminal and to reserve none (D-20261226-1715) |
| `hardening:consoles/login-prompts` | L2 | `systemctl show --property=LoadState getty.target` says `LoadState=not-found` | systemd knows no target of the logins on a console, "Login Prompts", so no boot announces it reached: it went with the logins (roadmap M4.235). Broken by a target of that name added in `/etc/systemd/system` and systemd told to read its units again, and mended by taking it away |
| `hardening:consoles/logind` | L3 | logind's own `NAutoVTs` property, read over the bus, is `u 0` | logind starts no login when a person switches to a virtual terminal. Broken by the file moved aside and logind told to read its configuration again, and mended the same way |
| `hardening:consoles/emergency` | L3 | `systemctl show --property=ExecStart emergency.service` holds `argv[]=/usr/lib/atomos/atomos-init emergency ;` | emergency mode runs atomos-init's message as the manager holds it, every drop-in read, a generator's in `/run` too, which the image's audit never sees. Broken by a drop-in in `/run/systemd/system` that runs `systemd-sulogin-shell` again and a reload, mended by taking it away |
| `hardening:consoles/rescue` | L3 | `systemctl show --property=ExecStart rescue.service` holds `argv[]=/usr/lib/atomos/atomos-init rescue ;` | rescue mode alike, broken and mended alike |
| `hardening:unit_masked/debug-shell.service` | L2 | `systemctl show --property=LoadState` says `LoadState=masked` | Nothing starts the debug shell, a device's `SYSTEMD_WANTS` among them. Broken by `systemctl unmask`, mended by `systemctl mask` |
| `hardening:credentials_refused/<unit>`, each of systemd 257's units that imports credentials and an image carries | L2 | `systemctl show --property=ImportCredential --property=LoadState` of the unit says `ImportCredential=` with nothing after it and `LoadState=loaded`: a name systemd has no unit of answers `not-found`, and holds nothing | The unit imports none of the credentials the machine was handed. Broken by a runtime drop-in that imports one glob again |
| `hardening:bluetooth/no_socket` | L2 | `socket(2)` of `AF_BLUETOOTH` answers `EAFNOSUPPORT` (`address-family-unsupported`), asked by the daemon outside any system call filter, which would answer the same | No Bluetooth socket, whoever asks ([decision 0406](../decisions/0406-bluetooth-leaves-atomos-1-0.md)). Unbreakable on a running machine -- nothing that would make it untrue is in the image or loadable --, shown able to fail by atomos-testkit's QEMU guest booted without the blocklist's word, where Debian's signed `bluetooth` loads and the family opens |
| `hardening:bluetooth/no_controller` | L2 | `/sys/class/bluetooth`, the class the stack registers as it loads, is not there (`path-absent`) | No Bluetooth controller driven, whatever adapter the machine has: its device is there and no driver holds it ([decision 0406](../decisions/0406-bluetooth-leaves-atomos-1-0.md)). Unbreakable on a running machine, shown able to fail by the same guest, where the kernel's virtual controller is driven |
| `hardening:importer_not_shipped/systemd-network-generator.service`, `/systemd-networkd.service` | L2 | `systemctl show --property=LoadState` of the unit says `LoadState=not-found` | networkd and its generator, which would import `network.*`, are not in the image (`CREDENTIAL_IMPORTS_NOT_SHIPPED`; decision 0337, its note of 2026-12-26). Broken by a unit of the name that imports it, added in `/etc/systemd/system`, and taken away again |
| `hardening:varlink_for_root/systemd-creds.socket`, `/systemd-hostnamed.socket` | L2 | The socket's file is mode `0600` | Only root opens the two Varlink sockets until systemd 261 (GHSA-5rm9-cc37-35gq). Broken by its mode flipped |
| `hardening:stopped_with_the_machine/systemd-bootctl.socket`, `/systemd-sysext.socket` | L1 | The socket's `/etc/systemd/system/<unit>.d/15-atomos-stopped.conf` says `Conflicts=` and `Before=shutdown.target` | The machine's stop stops it: a start of it still queued as the stop begins is cancelled ([stopped with the machine](#stopped-with-the-machine)). That systemd holds to it, every acceptance test's judgement of the machine's stops shows ([its stops](../boot/testd.md#its-stops)) |
| `hardening:not_periodic/apt-daily.timer`, `apt-daily-upgrade.timer`, `dpkg-db-backup.timer` | L3 | systemd knows no such unit (`systemctl show -P LoadState` says `not-found`) -- it went with the package tooling (Q-402) -- or `systemctl is-enabled <unit>` says `disabled`, where the image keeps its tooling. Broken by the timer enabled: the package's, or one put in `/etc/systemd/system` where there is none | Nothing periodic tries to administer a machine that is updated by being replaced |
| `hardening:confined/<unit>` | L3 | `systemd-analyze security --threshold=<ceiling> <unit>` passes, for the time service's units on every machine -- the steerer, the synchronising process and the waiter, and the server where the machine serves time ([time](time.md#hardening)) --, NetworkManager where there are networks, Unbound where one is served, Kea where one has a pool, `wpa_supplicant` where `wifi` is among the drivers, `atomos-keyring` where the vault opens at boot ([the keyring](../boot/atomos-keyring.md)), and on a desktop `atomos-consoles-halted.service`, the consoles' unit a unit whose failure halts the machine starts ([decision 0269](../decisions/0269-the-start-flow-a-compositor-per-session-joined-by-one-handover-frame.md) point 3), measured as its file stands, for it runs only as such a failure halts the machine: it has no `hardening:running/` claim | systemd's own measure of what the daemon may do is under its ceiling on the running machine — the drop-in applied, and nothing lifted it |
| `hardening:running/<unit>` | L3 | its manager says `<unit>` `active` ([`unit-active`](../boot/testd.md#the-file-it-reads)). Broken by the unit stopped, held stopped while it is asked as every unit a breaker stops is ([how each claim is broken](../boot/testd.md#how-each-claim-is-broken)) -- `wpa_supplicant`, which the bus starts for its name, NetworkManager asks for again as soon as it finds it gone -- and started again | It runs, confined: a measure of a unit nothing started says nothing |
| `hardening:exposure/every_unit_held` | L3 | Every service `systemctl` lists as running, and every unit atomos wrote under `/etc/systemd/system` (a file, no template) running or not, is held: under its exposure ceiling, which its own claim (`hardening:confined/<unit>`, `services:confined/<name>`) holds it to; run as its package ships it, named in `AS_SHIPPED` with its reason (Q-091); or under the ceiling its unit says (`X-AtomosExposure=`), scored by `systemd-analyze security` against it. A unit that says none and is named nowhere is named; one scored above what it says is named with its score and its ceiling; a machine whose units systemd cannot list fails it. A unit of the test's own, in its slice, is not asked. Broken by a transient unit of nobody's | No unit is left without a ceiling unnoticed: a daemon a new package starts, or a unit of atomos's own written without one, fails the boot until its unit says its ceiling or somebody writes down why not ([below](#what-the-exposure-score-counts)) |
| `hardening:nothing_refused` | L3 | No enforcer refused anything in this boot (D-20261227-1526-6; roadmap M4.97, M4.283), read by the test daemon itself (`nothing-refused`): AppArmor's refusals, a unit's system-call filter's (the kernel's records of type 1326 -- an end, a signal or an error, but the one error systemd answers by design as a kernel without what was asked would, counted apart: `ENOSYS` to `clone3`, so that glibc falls back to `clone`; an error to `socket`, a family the unit may not open, refuses as every other does), a Landlock domain's (type 1423, from Linux 6.15; the image's 6.12 records none), from the kernel's own audit records in the journal; systemd's refused starts of a unit's program (its catalogue's message `641257651c1b4ec9a8624d7a40a9e1e7` with `EPERM` or `EACCES`); and a mediator's access record that refuses (decision 0297 point 6), written by one of the mediators by its unit and user -- none runs yet, so any unit's is named as forged. A line a process wrote that only looks like one is named as forged and counts for nothing. Each refusal named by its enforcer, wall, object, program and unit -- the record's own, or the unit its process is in while it lives, or once it ended the one unit journald's own fields place its process number running its program in --, grouped by enforcer and wall; and none of the kernel's records was lost unseen: records of the boot read at all and every serial of them, the audit status's count of records lost nought, the printk rate limit off (a test image's command line sets `sysctl.kernel.printk_ratelimit=0`), AppArmor's audit mode one that records refusals, the kernel recording every refusing answer of a filter's (`/proc/sys/kernel/seccomp/actions_logged`), and systemd laying its filters to be recorded -- PID 1 and every person's service manager running (a test image's command line hands PID 1 `SYSTEMD_LOG_SECCOMP=1`, which `/proc/1/environ` must hold, and the persons' managers the same by `systemd.setenv=`, which each one's environment must hold). Held, it says whether the kernel records Landlock's refusals: below ABI 7 (Linux 6.15) it records none, said, until the images run atomos's own kernel (roadmap M24.13). A journal, a status, a mode or a file that cannot be read fails it. A refusal a profile quiets itself (a `deny` rule) is the profile's decision and recorded only under the audit mode `noquiet` or `all`. `atomos test` asks it once more at the end of every run, on the image's line to its daemon, after every claim, disturbance and breaker and all of the prober's traffic, and that answer is the claim's; a refusal while the claims were broken fails the breaking run, but the one a breaker declares it provokes, while that breaker is broken, and the one a claim declares its probe provokes, while it is asked (`updates:receiver_unix_alone`'s sockets); and a refusal a program bears by design, its program's, by that enforcer's answer, of that call, declared beside its walls (`atomos_program_manifest::BORNE`, each list with why -- among them the memory protection key V8 takes as Node.js starts, refused only where `MemoryDenyWriteExecute` leaves it nothing to guard, roadmap M4.346), counted and said apart. The unit's system-call filters are systemd's; a filter a program of atomos lays on itself (decision 0139's helpers) is laid without the log flag: its errors go unrecorded, its ends are recorded as every end is. A Landlock refusal names the program that laid the domain, which a child it started runs under too. | No wall refused anything any test did: a profile, a filter, a domain, a start or a mediator that blocks what its program needs, or an attack it stopped, fails the test that saw it, on every image |
| `hardening:apparmor/every_process_profiled` | L3 | On a server image -- no desktop, no kiosk -- every process of every running service, found by the unit's control group, has an AppArmor label ending ` (enforce)` (`/proc/<pid>/attr/apparmor/current`; a kernel without AppArmor reports none, which is as unconfined); a process of a unit that is a debt row of its own in `UNPROFILED` -- every unit seen running on the flagship, every daemon a claim of its own holds under its ceiling, atomos's units of a server image's storage, backup, SSH, time, health, vault, updates and Setup, systemd's that the claims start over the bus, each ended by roadmap M4.9 and due 2027-03-22 -- or of one of the configuration's own services passes, and is said with its program; a unit that is none of them fails, named, and the crate's tests hold every unit the exposure claim knows to a row. A running unit without a control group, a process whose program cannot be read, and a machine whose units cannot be listed fail it. Services are asked, not a login's session or PID 1's own; a kiosk runs a person's session, so its image waits with the desktop's half. Broken by a transient unit of nobody's | Every service of a server is confined by an enforcing profile, once M4.9 writes them; until then the debt is said on every boot and ends on its day |
| `hardening:apparmor/enforced/<profile>` | L2 | On a machine with a unit whose profile is enforced, one per such profile but `atomos-consoles-halted`'s -- that unit runs only as the machine halts, and the breaker's mend would start it and put the consoles on a person's screen; its profile enforced is the halting desktop's QEMU claims' (`desktop_halted::a_desktop_machine_a_failed_unit_halts_puts_the_consoles_back_before_it_stops`, its case `screen-refused`) --: the kernel's policy lists it in enforce mode (`/sys/kernel/security/apparmor/profiles`, read by the test daemon itself, `profile-enforced`); listed in another mode, or not at all, fails it, naming the profile. Broken by taking the profile away (`.remove`) and stopping the unit, the claim's answer naming the profile; mended by the one loader, which loads every enforced profile again and restarts none of their units, and the unit started again. A start while the profile is gone systemd refuses (`status=231/APPARMOR`) -- the unit is never run unconfined, as the QEMU test shows --; the QEMU test starts it, not the breaker, because a breaker's declared refusal (its `refusing` line) names no program and would excuse the same change of every program while the breaker is broken, where the QEMU test declares the kernel's record of that refusal by the program the record names and wants it: the kernel records a refused change at every start systemd spawns (Linux 7.3.10's `aa_change_profile`, security/apparmor/domain.c:1535-1548 and :1650, audits it unquieted, as a profile's audit mode is normal; measured 2027-01-01 on Debian's 6.12.123, twenty spawns and twenty records, none lost). For a unit started on demand alone (the restart's wait), the claim starts the one loader first -- never the unit -- and reads the list by a script of its own; broken by the profile loaded again in complain mode, the answer naming the mode, and mended by the loader, which restarts none of the units it loads for (the coordinator's ruling of 2027-01-01) | A confined service runs under its profile, enforced, or not at all |
| `hardening:apparmor/loaded_before/<unit>` | L2 | Each enforced unit is ordered after the one loader of the enforced profiles, `atomos-apparmor-profiles.service`, as systemd holds it (`systemctl show --property=After`). Broken by a copy of the unit without that order laid above the image's (`/run/systemd/system.control`) For a unit started on demand alone, it also wants or requires the loader (`--property=Wants`, `Requires`), so that its own start pulls the loader in; broken by a copy of the unit without its `Wants=` of the loader, the answer naming which it lacks | A service starts only once what confines it is loaded (STD-SEC-77) |
| `hardening:apparmor/attached/<unit>` | L2 | For a unit started on demand alone (the restart's wait): the last `AppArmorProfile=` of its files as systemd reads them (`systemctl cat`) names its profile without `-`. Broken by a drop-in above the image's that adds the `-`, the answer saying the line it found | Without its profile loaded, the unit's start fails, closed (`status=231/APPARMOR`): it never runs unconfined |
| `hardening:apparmor/parser_run_by_the_loader_alone` | L2 | On a machine with the parser (an enforced unit, or a cluster's member): no file under any directory of systemd's unit search path names `AppArmor`'s parser, by its path or by its name, but the one loader's own file, `/etc/systemd/system/atomos-apparmor-profiles.service`; every other file that does is named, and a directory that cannot be read fails it. The build refuses the same of every unit it writes, a second loader, and `CAP_MAC_ADMIN` on any program but the loader. Broken by a unit of root's that runs it | The parser is no way into the kernel's policy: the profiles' one loader runs it, root's, with `CAP_MAC_ADMIN` alone, and on a cluster's member k3s's containerd, for the profile of its containers, from inside k3s, in no unit of its own -- nothing else |
| `hardening:no_private_keys` | L2 | No file under `/` begins like a private key — none excepted: the host key the machine made for itself lies under `/run`, the kernel's and no part of the image | Whoever put one there, it is not on every machine built from this configuration |
| `hardening:no_snakeoil` | L2 | On every image, ssl-cert or not: neither `/etc/ssl/private/ssl-cert-snakeoil.key` nor `/etc/ssl/certs/ssl-cert-snakeoil.pem` is there -- as a file, a link or a dangling one -- and no link under `/etc/ssl/certs` names the certificate, by its name or its whole path. A directory it cannot search fails the claim. Broken by a certificate placed where ssl-cert's would be, and taken away | The snakeoil pair is not made, in the image or on the machine (the cryptography standard of 2026-12-13): a self-signed RSA-2048 certificate nothing atomos configures reads ([what a package makes for one machine](apt.md#what-a-package-makes-for-one-machine)) |
| `hardening:confinement/landlock`, `confinement/seccomp` | L3 | `atomos-testd confinement landlock` and `confinement seccomp`, each run by `systemd-run --wait --pipe --collect` in a transient unit of a name of its own for each run (`atomos-confinement-<layer>-<shell's PID>.service`) under `DynamicUser=yes` -- a user of its own, no capability, `no_new_privs`: the kernel answers `landlock_create_ruleset(LANDLOCK_CREATE_RULESET_VERSION)` with ABI 6 or later, and each layer is laid by atomos-confinement's own functions, in a helper's order, in a child the subcommand starts again by the one start of a helper (`atomos_confinement::parent`), which asks one call the layer must refuse: under the domain that grants nothing (`restrict_access`) a directory that opens in a child with no layer is refused `EACCES`; under that domain and the filter of the subcommand's list (`restrict_system_calls`, `mmap` on it) a call off the list and the program mapped to be run end the child by `SIGSYS` -- two ends the kernel records, which the claim declares it provokes (seccomp, `kill_process`, `gettid` and `mmap`), so that `hardening:nothing_refused` counts them for nothing --, while new memory mapped to be read and written runs (decision 0139 as amended 2026-12-30, REQ-PERM-293); memory made runnable after it was mapped (`mprotect`, `pkey_mprotect`) is refused by every filter, held by the filter's unit tests, but asked by no claim or breaker until the owner grants `mprotect(2)` its place (mpr-1). A process that holds a capability is refused the seccomp question, as one whose refusals would say nothing of a helper's. Broken by a drop-in over the units by their prefix (`atomos-confinement-<layer>-.service.d`), `SystemCallFilter=~landlock_create_ruleset` or `~seccomp` with `SystemCallErrorNumber=EPERM` -- a refusal of the unit's filter the breaker declares it provokes (seccomp, `errno`, the call), so that `hardening:nothing_refused` counts it for nothing while it is broken --, and taken away | The kernel lays the two layers of a helper's confinement that only it can ([decision 0139](../decisions/0139-the-desktop-s-helpers-confine-themselves.md)), for a process as unprivileged as a helper, on every image, and refuses what they must: a kernel built or started without Landlock, one older than Linux 6.12, one whose Landlock lacks a right the domain names, or one that reads the filter for another architecture fails it. Neither layer can be taken from a running kernel, so the breaker takes the call from the claim's process -- what a kernel without the layer would leave a helper |
| `hardening:confined_helpers/landlock`, `confined_helpers/seccomp` | L3 | The same two layers, laid and asked by `atomos-testd confinement <layer>` (the seccomp question's two ends declared as above) run by `systemd-run --wait --pipe --collect` in the transient unit `atomos-helpers-<layer>.service` under `DynamicUser=yes` and, each as a `--property=`, every wall the manifest compiler writes for a program whose helpers confine themselves ([decision 0323](../decisions/0323-one-description-per-program-on-systemd.md), `Helpers::Confined`): the baseline, `SystemCallFilter=@sandbox` after its `@system-service` and before `~@privileged ~@resources`, and a local socket alone -- systemd-run 257 takes no `RestrictAddressFamilies=none` for a transient unit, and `PrivateTmp=disconnected` only as `PrivateTmpEx=` (measured on atomos-build14, 2026-12-23). Broken by a drop-in over the unit (`atomos-helpers-<layer>.service.d`) that refuses it the calls of its layer alone, of `@sandbox` (`SystemCallFilter=~landlock_create_ruleset landlock_add_rule landlock_restrict_self`, or `SystemCallFilter=~seccomp`) -- a refusal, since an empty `SystemCallFilter=` leaves a transient unit's filter as it was (measured on atomos-build14) -- and taken away; the breaker declares the refusal it provokes (seccomp, `errno`, the layer's first call: `landlock_create_ruleset` or `seccomp`), which holds whatever layer the helper lays before it (the filter's layer lays Landlock first) | A service whose helpers confine themselves lets them (initstudy F-I1): `landlock_*` and `seccomp` are systemd's `@sandbox`, which `@system-service` leaves out, so that a helper under the baseline alone is refused its layers and ends before its work |
| `hardening:io_uring/refused/privileged`, `io_uring/refused/unprivileged` | L3 | `atomos-testd io-uring privileged` and `io-uring unprivileged`, each run by `systemd-run --wait --pipe --collect` in a transient unit of systemd's naming: root's, holding every capability, and the overflow user's (`--uid=65534 --gid=65534`, `nobody` and `nogroup`), holding none -- not `DynamicUser=yes`, which implies `RestrictSUIDSGID=`, a seccomp filter of systemd's. The process holds what its side names -- `CAP_SYS_ADMIN`, which the switch's value `1` would let through, or no capability at all -- and runs under no seccomp filter (`Seccomp: 0` in `/proc/thread-self/status`), so that a refusal is the switch's and no filter's; the kernel answers its `io_uring_setup(2)` `EPERM`. An instance made, or another answer (`ENOSYS` from a kernel built without io_uring), fails it. Broken by `kernel.io_uring_disabled` set to `0`, the kernel's default, and mended at `2` | io_uring is refused to every process, root's too (D-20261227-1555-9), as the kernel answers it -- not only the switch's value, which `hardening:io_uring` reads |
| `hardening:write_xor_execute/segment`, `write_xor_execute/shared-memory`, `write_xor_execute/temporary`, `write_xor_execute/var-temporary`, `write_xor_execute/state`, `write_xor_execute/runtime` | L3 | `atomos-testd write-xor-execute <way> open:memory-file`, run by `systemd-run --wait --pipe --collect` in the transient unit `atomos-write-execute-<way>.service` under `DynamicUser=yes` and, each as a `--property=`, every wall the manifest compiler writes for a program that keeps a state and a runtime directory -- the baseline, `MemoryDenyWriteExecute=yes` and what holds it after every call allowed (`SystemCallFilter=~shmat shmget`, `NoExecPaths=/ /dev /tmp /var/tmp`, `ExecPaths=/usr`), `/dev/shm` made `noexec` where its file system is made -- the two directories, and the places they grant made unexecutable. Each way is attempted with code written by the unit's process: a System V segment of mode `0700` written through one attach and attached `SHM_RDONLY|SHM_EXEC`; a file of mode `0700` written in `/dev/shm`, `/tmp`, `/var/tmp` (a private mount of its own), the state and the runtime directory and mapped `PROT_READ|PROT_EXEC`; the kernel's `EPERM` or `EACCES`, read back by name, holds it. The segment's row declares the refusal it provokes, the unit's filter answering `shmget` with an error, which `hardening:nothing_refused` excuses and without which the row fails (`Check::Provoking`). A memory file, written and mapped executable, is said open by name in every row (`memory-file open`), never passed; it fails the row where it is refused. Broken, each, by a drop-in over its unit that reopens its way alone (measured on atomos-build8, 2026-12-31): `SystemCallFilter=shmat shmget` after the refusal; `ExecPaths=/dev/shm`; for a place, an empty `NoExecPaths=` and every other place laid again -- `ExecPaths=` nested inside a place does not reopen it | `MemoryDenyWriteExecute=` alone holds nothing written from running (archreview-r163 R163-3, REQ-SEC-37): systemd 257 lays it on Linux 6.3 and later as `prctl(PR_SET_MDWE)`, which judges each mapping alone |
| `hardening:write_xor_execute/control/<way>`, for each way above | L3 | `atomos-testd write-xor-execute control <way>` in `atomos-write-execute-control-<way>.service`: the same unit without what holds the directive -- the directive kept, its closures and the places made unexecutable left out, `/dev/shm` without `noexec` -- where each way is mapped executable. Broken by the way's closure laid by a drop-in: `SystemCallFilter=~shmat shmget`, its refusal of `shmget` declared (`Breaker::Refusing`), or `NoExecPaths=` of its place | The negative control: the rows above are refused by what holds the directive, not by the directive or the act |
| `hardening:write_xor_execute/spawn` and `write_xor_execute/spawn/control`, on a machine with a desktop | L3 | `atomos-testd write-xor-execute segment shared-memory temporary var-temporary open:memory-file` in the service manager of the desktop's first person, as root reaches it (`systemd-run --user --machine=<person>@.host`), in the transient units `atomos-write-execute-spawn.service` and `atomos-write-execute-spawn-control.service` under the host spawn's walls (`A_PERSON_S_HOST_SPAWN`, which `atomos-modules`' tests hold to the unit it writes): System V's calls refused; `/dev/shm`, `/tmp` and `/var/tmp` the login's, `pam_namespace`'s tmpfs, not executable. The row declares the refusal of `shmget` it provokes, as the segment's row does. Its control asks the segment without the refusal, mapped. Broken by `SystemCallFilter=shmat shmget` over the unit, the control by `SystemCallFilter=~shmat shmget`, its refusal declared, each a drop-in in `/run/systemd/user`, the manager told (`daemon-reload`) | The host spawn takes no `NoExecPaths=`, which would put it in a user namespace of its own: what holds its places is the login's; its home stays executable (carrier: SELinux's `file execute` on the spawn's writable types, 07-selinuxmanifest1) |
| `hardening:write_xor_execute/units` | L2 | For every daemon atomos confines that holds `MemoryDenyWriteExecute=yes` as systemd shows it -- at least one does --, `systemctl show` reports what holds it, read by the test daemon itself (`write-xor-execute-held`): `NoExecPaths=` beginning `/ /dev /tmp /var/tmp`, `ExecPaths=` beginning `/usr`, and an allow list of system calls without `shmat` or `shmget` (as measured on atomos-build18, 2026-12-31). Broken by an empty `NoExecPaths=` over `atomos-power.service` | The real units a writer made hold the closures, not only the rows' transient ones |

That a unit given a credential by a keyring starts after it (STD-SEC-77) is
not a claim of a running machine: a unit file is the same on every machine
built from it, and a template is only ever its instances there, so the image
audit asks it of the finished tree -- every service unit that loads a
credential from the keyring's socket or the early unlock's says `After=` the
unit until which nothing answers there -- the vault's gate, or the early
unlock -- or the build stops ([what the finished image may not
carry](../build/modules.md#what-the-finished-image-may-not-carry)). The firewall's half is
`firewall:before_the_network`: nothing is reached before the networks are up,
and they come up only after the ruleset. AppArmor's half is
`hardening:apparmor/loaded_before/<unit>`: each enforced unit starts after
the one loader of the enforced profiles.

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

The blocklist's own tests are `atomos-config`'s: every name the list refuses
on the command line once, as the kernel spells it, the word the one of its name
on the line; and a property test holding the kernel's comparison, modelled
on `blacklisted()`, to the list -- a module of any name, spelt with dashes or
underscores, is refused by name exactly when the list refuses it. `deliver`'s tests
hold every line an image or its test image boots with, measured or not,
under the kernel's `COMMAND_LINE_SIZE`.

The **oracle** --
`debian_s_kernel_has_no_blocked_module_built_in_and_none_needs_one_unlisted`,
run by the `mechanism` stage -- reads the kernel every image installs, the
package `linux-image-amd64` depends on, from Debian's archive, laid whole
(dpkg's filters would leave out the very modules it judges) with its
`modules.dep` made by Debian's own `depmod`, pinned; not the build
machine's kernel, whose cloud flavour carries no Bluetooth or Wi-Fi
module. It refuses a kernel that carries none of the modules of a category
whose modules need others, so that it never passes having judged nothing
(its breaker,
`a_kernel_that_carries_none_of_a_category_s_modules_is_refused_by_the_oracle`,
a tree of two files with no Bluetooth module). It asks the two things a test
of our own cannot: from the kernel's own `modules.builtin`, that no blocked
module is built in, where the kernel's refusal by name never meets it; and
from its `modules.dep`, that nothing depending on a blocked module was left
out, and that each a category leaves off the command line needs one it
refuses there. A driver Debian adds next year that needs `firewire-core` is found there
([§7](../../CONTRIBUTING.md#generated-configuration-is-validated-by-the-tool-that-reads-it)).

The **QEMU test** --
`blocked::a_blocked_module_is_refused_by_the_kernel_by_its_name_and_loads_where_the_line_leaves_it_out`,
`atomos-testkit`'s -- boots Debian's kernel under Secure Boot with the
image's line and has PID 1, as root, load Debian's own signed `minix` with
`insmod` from a path of its own: refused with `Operation not permitted`, the
kernel saying `Module minix is blacklisted`, while `fat`, as signed and as
free of needs, loads beside it. Its breaker boots the same guest without the
word: the kernel lists nothing, and `minix` loads.

The **QEMU test of DMA** --
`dma::every_device_is_translated_and_the_stub_keeps_a_bridged_device_from_memory`,
`atomos-testkit`'s -- boots Debian's kernel under Secure Boot with the
image's line on a PC with Intel's IOMMU as QEMU emulates it, its disk
behind a PCIe root port of its own: every device the kernel finds is in a
group of the domain `DMA`, and QEMU's own trace of the writes to the
configuration space (`pci_cfg_write`) shows the kernel found the port with
its bus master bit cleared -- the stub's one write, which nothing on the
machine can read afterwards: the kernel's first write to a command register
toggles its INTx disable bit over the value it found (`0x403` where the stub
cleared the bit, `0x407` where the firmware's `0x7` stood). Its breaker boots
the same guest with `iommu.passthrough=1` and without the stub's word: every
group `identity`, and the port as the firmware left it.

## Pitfalls

**There is no block**, and writing one is an unknown field rather than a switch:

```yaml refused syntax
# gw01.atomos.yaml
hardening:
  ip_forward: true
```

**A machine that joins two networks does not route between them.** Forwarding
follows from running a network (`role: provider`), never from being on two.

**IPv6 is off on every image, but on a link where it joins a foreign
network.** `all` and `default` stay at `disable_ipv6 = 1`; the atomos Network
Manager is to turn it on for one link alone, where the machine joins as a
client a network somebody else runs (A-6, [firewall](firewall.md#ipv6-where-the-machine-joins-a-network),
roadmap M21.28, not built yet). Until it does, a network that offers only
IPv6 is a network this machine cannot use.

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
kernel trusts — a DKMS build is the usual case, and nothing is compiled on a
machine atomos brings ([decision 0300](../decisions/0300-the-exit-from-debian.md)).
The line's own kernel trusts the release's certificate alone, and the
modules the release ships are to be signed with its key once the build
passed its tests (roadmap M24.14, the block 02-kernelsign; not built yet),
so that the kernel loads everything the image brings.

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

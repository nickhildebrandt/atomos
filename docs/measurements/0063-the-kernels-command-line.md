# 0063 — The kernel's command line

**Date:** 2026-10-23
**Question:** Cutting the kernel to atomos (W13) reads the Kernel
Self-Protection Project's recommended command line against Debian 13's
kernel. Which of its words change something on a running atomos machine,
what does each cost a program, the network and the boot -- and is the one
that costs every system call, `pti=on`, worth it on a processor Meltdown
does not reach?
**Answer:** **What was adopted costs a program nothing measurable and the
network one to two per cent; it costs the boot, in proportion to the
memory**: `init_on_free` wipes all of it as the kernel takes it over, 74 ms
on a machine of 2 GiB and 0.6 s on one of 16 GiB with eight threads --
about 40 ms a GiB. **`pti=on` doubles what a system call costs** on this
AMD processor, which the kernel says Meltdown does not affect: not taken,
and the owner's to decide (Q-267). And every word adopted is one the
running kernel can be asked about but two, which it reports nowhere.

**Amended 2026-12-30:** `proc_mem.force_override` is `ptrace` where the
configuration has a desktop session and `never` everywhere else, with
Yama's ptrace scope (Q-577;
[below](#amendment-of-2026-12-30-proc_memforce_override-follows-the-ptrace-scope)).

---

## Input

The fixture of measurements 0056 to 0060, `bare`: one machine, a network of
DHCP, `ssh` for one account with `sudo`. Built three times, the kernel's
command line the only difference:

- **before**: `atomos.upper_size=50% lockdown=integrity module.sig_enforce=1`,
  as every image had it;
- **adopted**: before, and `init_on_alloc=1 init_on_free=1 slab_nomerge
  page_alloc.shuffle=1 randomize_kstack_offset=on vsyscall=none
  iommu.passthrough=0 iommu.strict=1 proc_mem.force_override=never
  kfence.sample_interval=100`;
- **with `pti=on`**: adopted, and `pti=on`.

`hardened_usercopy=1`, which the images carry now, was not in any of them:
it is Debian's default, and every one of the three had it.

Debian's kernel 6.12.113+deb13-amd64, as the images carry it.

## Hardware

An AMD Ryzen 7 PRO 8700G, 8 cores and 16 threads, 60 GiB, Linux
6.12.107+deb13-amd64; QEMU 10.0.13 under KVM, `-cpu host`, two processors
and 2 GiB unless said, each boot of the disk a snapshot. The kernel says of
the processor: `meltdown: Not affected`.

## Method

Each image booted and reached over `ssh`, then asked, as a script:
`systemd-analyze`'s first line, `/proc/meminfo`, what each word changes --
the links in `/sys/kernel/slab`, the shuffle's and KFENCE's parameters, the
`[vsyscall]` line of a process's map, the kernel's log of its boot -- and
three rounds of four programs:

```text
sh -c 'i=0; while [ $i -lt 3000 ]; do /bin/true; i=$((i+1)); done'
dd if=/dev/zero of=/dev/null bs=1 count=2000000
sh -c 'seq 1 2000000 | sort -R | sort -n > /dev/null'
sh -c 'head -c 2147483648 /dev/zero | cat > /dev/null'
```

Before six times, the other two three times, one after another. Then each
asked how the claims would ask it -- a byte written through
`/proc/$$/mem` into a page the shell mapped read-only, KFENCE's sampling
stopped and started again. Then before and adopted booted with 8 and
16 GiB, twice each; and at 16 GiB with the memory allocated before the
machine starts (`-mem-prealloc`), with two and with eight processors, twice
each. Last, a program of the measurement's own, static, over the loopback
interface three times in each of three boots: 4 GiB through TCP in writes of
64 KiB, 200 MiB in writes of 256 bytes with `TCP_NODELAY`, and a million
UDP datagrams of 64 bytes, the sending timed.

## Raw numbers

Medians, with the least and the most:

| | before | adopted | with `pti=on` |
| --- | ---: | ---: | ---: |
| The kernel's part of the boot | 746 ms (742–764) | 820 ms (812–820) | 852 ms (835–876) |
| systemd's part | 1,990 ms (1,964–2,032) | 2,033 ms (1,973–2,041) | 2,052 ms (2,050–2,060) |
| `MemAvailable` | 1,542 MB (1,505–1,566) | 1,521 MB (1,520–1,552) | 1,536 MB (1,502–1,551) |
| `Slab` | 34.6 MB | 35.3 MB | 35.2 MB |
| 3,000 programs started | 894 ms (884–909) | 904 ms (894–967) | 993 ms (987–1,024) |
| 2,000,000 reads of one byte | 1,352 ms (1,345–1,370) | 1,352 ms (1,334–1,364) | 2,792 ms (2,720–2,861) |
| Two million lines shuffled and sorted | 7,434 ms (7,406–7,528) | 7,431 ms (7,405–7,449) | 7,453 ms (7,445–7,525) |
| 2 GiB through a pipe | 478 ms (471–521) | 476 ms (472–521) | 769 ms (762–790) |

What each word changed, before and adopted:

| Asked | before | adopted |
| --- | --- | --- |
| The kernel's log: `mem auto-init:` | `heap alloc:on, heap free:off` | `heap alloc:on, heap free:on` |
| Links in `/sys/kernel/slab` -- caches merged into another | 124 | 0 |
| `/sys/module/page_alloc/parameters/shuffle` | `N` | `Y` |
| `/sys/module/kfence/parameters/sample_interval` | `0` | `100` |
| The kernel's log: `TLB invalidation policy:` | `lazy mode` | `strict mode` |
| The kernel's log: `Default domain type:` | `Translated` | `Translated (set via kernel command line)` |
| `[vsyscall]` in a process's map | no | no |
| A byte through `/proc/$$/mem` into a read-only page | written | `dd: error writing '/proc/759/mem': Input/output error` |
| KFENCE's sampling set to `0`, then `100` | -- | `kfence: disabled`, `kfence: re-enabled` |

The kernel's part of the boot, by memory:

| Memory | Processors | before | adopted | "deferred pages initialised in", adopted |
| --- | ---: | ---: | ---: | ---: |
| 2 GiB | 2 | 746 ms | 820 ms | |
| 8 GiB | 2 | 756, 784 ms | 1,656, 1,693 ms | |
| 16 GiB | 2 | 751, 784 ms | 5,748, 6,129 ms | 5,072 ms |
| 16 GiB, allocated beforehand | 2 | 794, 807 ms | 2,746, 2,748 ms | 1,852, 1,876 ms (before: 40, 44) |
| 16 GiB, allocated beforehand | 8 | 872, 926 ms | 1,861, 1,883 ms | 600, 684 ms (before: 16, 20) |

Without the memory allocated beforehand, the host gives the machine each
page as it is first touched, and wiping all of it touches all of it: the
seconds are the host's as much as the kernel's. Allocated beforehand, the
wipe runs at the memory's speed, on as many threads as the machine has.

Over the loopback interface, nine times each:

| | before | adopted |
| --- | ---: | ---: |
| 4 GiB through TCP, 64 KiB writes | 935 ms (924–950) | 956 ms (950–959) |
| 200 MiB through TCP, 256-byte writes | 3,016 ms (2,934–3,082) | 2,943 ms (2,834–3,038) |
| A million UDP datagrams of 64 bytes sent | 2,870 ms (2,828–2,896) | 2,908 ms (2,901–2,949) |

## What it decides

- **The adopted words go on every image's command line**, from one list
  (since the amendment below, `atomos_config::expectations::kernel_command_line`,
  which adds the word of the image's ptrace scope) that the delivery
  step writes and the claims ask about: each asked of what the running
  kernel reports, says as it boots, or does -- never of `/proc/cmdline`.
  Two it reports nowhere, `randomize_kstack_offset=on` and
  `hardened_usercopy=1`, both Debian's defaults; they are written so the
  image says them, and nothing claims them
  ([the hardening module](../modules/hardening.md#the-kernels-command-line)).
- **`init_on_free`'s boot is accepted**: about 40 ms a GiB on eight threads,
  once a boot, for memory that holds nothing of what it held before. A
  program and the network pay one to two per cent for it, at most.
- **`pti=on` is not taken** without the owner: on a processor Meltdown does
  not reach it doubles a system call and slows a pipe by 60 % for an attack
  that needs code on the machine, and on one Meltdown does reach, the kernel
  isolates the page tables by itself (Q-267).
- **`kfence.sample_interval` is the one word a running machine can change**,
  and its claim the one of them with a breaker.

## Amendment of 2026-12-30: `proc_mem.force_override` follows the ptrace scope

The adopted line carried `proc_mem.force_override=never` on every image.
It now carries `never` only where the configuration has no desktop
session, and `ptrace` where it has one -- the scope Yama's `ptrace_scope`
takes from the configuration ([Q-577](../QUESTIONS.md), as amended on
2026-12-23; the owner's [Q-575](../QUESTIONS.md): programs a person starts
from a terminal may use ptrace and gdb). Built by tracescope, the form of
the workflow suite's amendment of 2026-12-24 (42-workflowwalls, not
landed), measured again on this base's kernel.

- **The cause, measured.** Under `never` nobody, a process's own tracer
  included, forces a write through `/proc/<pid>/mem` into what it mapped
  read-only, and GDB writes its breakpoints that way. Measured in QEMU on
  a machine without a desktop session, as root, who holds
  `CAP_SYS_PTRACE` and so traces under scope `2` (Debian's `gdb`, in
  batch mode; `traced::` in atomos-cli's QEMU tests, which print each
  answer):
  - `gdb -ex "break write" -ex "run debugged-by-root > out" /bin/echo`
    (a pending breakpoint): `Breakpoint 1 (write) pending.`, then
    `[Inferior 1 (process 2759) exited normally]` -- never stopped, the
    word written to its end. GDB said no error; the breakpoint, and its
    own on the loader's library events, were never written.
  - `gdb -ex starti -ex "print *(unsigned char *) $pc = *(unsigned char *) $pc" /bin/echo`
    (the byte of code the program stands at, written back in its place):
    `Program stopped.` at the loader's first instruction, then
    `Cannot access memory at address 0x7ffff7fe4340`.

  Under `ptrace`, on a machine with a desktop session, the person's GDB,
  started from a terminal of her session, with the same commands:
  `Breakpoint 1, 0x00007ffff7ec45e0 in write () from /lib/x86_64-linux-gnu/libc.so.6`
  and its 14 frames, then `exited normally`; and the byte written back,
  `$1 = 72 'H'`. Her `gdb -p` of a program she started in another
  terminal stays refused (`ptrace: Operation not permitted.`): Yama's
  scope `1`, not this word, decides whom she traces.
- **The scope.** `ptrace` only with a desktop session, never elsewhere,
  decided in one function (`PtraceScope::forced_writes`) beside the scope
  (`PtraceScope::of`), and written last of the line by
  `kernel_command_line`. An image without a desktop session keeps this
  measurement's adopted line, its word moved to the end.
- **What is given up.** With `ptrace`, a process that traces another --
  under scope 1 only a descendant it started, or one that named it with
  `PR_SET_PTRACER` -- may write into that process's read-only mappings,
  its program's code among them. A process that traces nothing still may
  not: `hardening:kernel/proc_mem` asks exactly that, on both kinds of
  image, placed at the `desktop` block where that decided the word; the
  word itself is asked by `hardening:kernel/command_line`. The secret
  holders of the session are undumpable, so that no process of the
  person's traces them in the first place.
- **No new measurement of cost.** The word changes who may write, not how
  memory is handed out or wiped; the numbers above stand for both.

## What is not measured here

Real hardware -- the wipe of a machine with tens of GiB booting on its own
processors, without a hypervisor between; an Intel processor; a machine
forwarding packets between two networks rather than to itself; and
PostgreSQL or a browser under load, which free more of the kernel's memory
than these programs do.

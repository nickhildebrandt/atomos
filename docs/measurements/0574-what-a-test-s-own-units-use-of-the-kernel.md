# 0574 -- What a test's own units use of the kernel over the acceptance tier

**Date:** 2026-12-31 (block testunits; roadmap M3.259; the review of
testimagefit's finding 3)
**Question:** The units a test image's layer lays of its own -- the
claims' daemon (`atomos-testd.service`), the access points
(`atomos-test-radios.service`), the stand-in for atomos Setup
(`atomos-test-setup.service`, `atomos-test-setup-nv.service`) -- ran
without the hardening baseline and without a bound on their capabilities
or address families. What does each of them, with every process it
starts, ask of the kernel over the whole acceptance tier's claims in
QEMU -- capabilities, address families, devices, files written,
mounts, namespaces, and the other calls a wall of the baseline refuses
-- so that each case of the unit module's case for the test
(`atomos_modules::systemd::tested::Tester`) is held to that and no more?
**Answer:** **Each case uses a closed few of what it was granted, and is
now held to that.** The claims' daemon, with every program it runs,
asked for 25 of the kernel's 41 capabilities and opened sockets in five
families (`AF_UNIX`, `AF_INET`, `AF_INET6`, `AF_NETLINK`, `AF_PACKET`);
it mounts, enters and makes namespaces, sets the clock and the name,
loads modules, maps one page written and run (grep's), runs set-user-ID
programs as users and opens the devices its claims are about -- a
checker of the whole machine, which lifts every wall of the baseline but
four. The access points asked for five capabilities and four families,
mounted and entered network namespaces, and read `/dev/rfkill`. The
stand-in for Setup's seal asked for two capabilities, no socket, one
device (`/dev/tpmrm0`), and wrote to the ESP alone; the stand-in for its
NV indices one capability, no socket, the same device, and wrote
nothing. Each case's unit now says exactly these
(`atomos_modules::systemd::tested`, REQ-TESTIMAGE-16): the two stand-ins
are two cases, and the seal's writes the ESP alone, the rest of the root
read-only to it (`ProtectSystem=strict`, `ReadWritePaths=/efi`).

---

## Input

- **The tree:** develop d2e9486d5de, the commit the block was laid on,
  with a scratch probe of the block's own that never lands (the scratch
  worktree `atomos-testunitsprobe`, staged there and removed after):
  `crates/atomos-testd/src/grants_probe.rs`, started by the daemon, the
  access points and the stand-in for Setup at their start, and a
  harness's hook in `atomos-testkit`'s `Workspace::drop` that appends
  every probe line and every claims' summary of a test's logs to one
  file on the build VM.
- **The tier:** every QEMU test of the acceptance tier, the three parts
  QA ran on the same commit (126, 100 and 249 tests of 475, the same
  partition, read from QA's logs of d2e9486d5de), `--include-ignored`;
  and a fourth part of the 111 tests those three left no record of
  (54 and 57, `--exact`), so that no test is left out by a part cut
  short under load.
- **The record:** the kernel's own, by ftrace, in an instance of tracefs
  of each unit's own: `set_event_pid` of the unit's main process with
  `options/event-fork`, so every process it starts is traced and none
  other; kprobes on `cap_capable` (the capability and its options, an
  unaudited check said as such), `do_filp_open` (path and flags),
  `do_mkdirat`, `do_unlinkat`, `do_renameat2`, `path_mount`,
  `kernel_clone` (its flags, for a namespace a clone makes); the system
  calls' tracepoints of `socket` (the family), `unshare`, `setns`,
  `init_module`, `finit_module`, `bpf`, `ptrace`, `sched_setscheduler`,
  `sched_setattr`, `mprotect` and `mmap` asking for an executable page
  (a writable one besides read as W+X), `personality`, `clock_settime`,
  `clock_adjtime`, `settimeofday`, `adjtimex`, `umount`, `pivot_root`,
  `sethostname`, `setdomainname`, `keyctl`, `add_key`, `request_key`,
  `swapon`, `swapoff`, `reboot`, `kexec_load`, `kexec_file_load`,
  `perf_event_open`; and `sched_process_exec`. Each distinct record is
  said once a unit, as `GRANTSPROBE <unit> <command> <event> <fields>`.
- **What it does not see:** every other system call -- so the system
  call filter's set is judged by the calls above that lie outside
  `@system-service`, not by a whole list --; what a process reads, but
  for what it opens; and a test the tier does not run.

## Hardware

- **Hosts:** the project's build VMs, beside other lanes' work, 64 cores
  each (the runs' logs): the probe's parts on atomos-build3, -build5,
  -build11 and -build18, the fourth part's two halves on atomos-build17
  and -build15; processor, memory and storage not recorded with these
  runs.
- **Guests:** each test's machine as its test sets it; the kernel the
  image's own.

## Command lines

The probe's parts, from the scratch worktree, with QA's arguments of the
same commit (`--include-ignored`, the same filters and skips) and the
test names of each part:

```
vm-qemu.sh ~/tcc/atomos-testunitsprobe -- -p atomos-cli --features qemu --test qemu -- --include-ignored --test-threads <5|8> <part's names or filters>
vm-qemu.sh ~/tcc/atomos-testunitsprobe -- -p atomos-testkit --features network,qemu --test qemu -- --include-ignored --test-threads 8
vm-qemu.sh ~/tcc/atomos-testunitsprobe<2> -- -p atomos-cli --features qemu --test qemu -- --include-ignored --test-threads 6 --exact <the half's 54 or 57 names>
```

The lines of a part read from the block's `target/grants-probe.log` on
its build VM once it ended, and summed per unit by distinct record.

## Results

The fetched records lie in `~/tcc/offload-logs/` as
`testunits-probe-grants-<part>.log`; the parts' logs beside them.

### The claims' daemon, `atomos-testd.service`, and all it ran

Over every test of the tier whose machine booted a test image under the
probe (the daemon runs in each): 248 tests, of 294 whose workspace ended
under the probe and 254 that left a record of any of the four units.
The fourth part, run last for the 111 tests the first three left no
record of, added no capability, family, device or call to any unit's.

**Capabilities** the kernel was asked for (`cap_capable`), each with
programs that asked (`(noaudit)` where some checks were unaudited too):

| Capability | Asked by (some of) |
| --- | --- |
| `CAP_AUDIT_CONTROL` | atomos-testd (the audit's netlink socket, `probe/audits.rs`) |
| `CAP_AUDIT_WRITE` | runuser, usermod |
| `CAP_BPF` | atomos-testd, ip |
| `CAP_CHOWN` | atomos-testd, chown, cp, mktemp, mv, sed, usermod |
| `CAP_DAC_OVERRIDE` | atomos-testd, cp, dd, journalctl, ln, mv, rm, sed, sh |
| `CAP_DAC_READ_SEARCH` | atomos-testd, awk, cp, dd, journalctl, readlink, runuser |
| `CAP_FOWNER` | atomos-testd, chmod, mktemp, sed, sh |
| `CAP_FSETID` | atomos-testd, chmod, cp, mv, sed, usermod |
| `CAP_MAC_ADMIN` | sh |
| `CAP_MKNOD` | mknod |
| `CAP_NET_ADMIN` (noaudit) | atomos-testd, busctl, hostnamectl, ip, iw, dig |
| `CAP_NET_BIND_SERVICE` | atomos-testd |
| `CAP_NET_RAW` | atomos-testd, busybox, nmap |
| `CAP_PERFMON` | atomos-testd |
| `CAP_SETGID` | atomos-testd, id, mount, nmcli, nsenter, runuser, setpriv, sshd |
| `CAP_SETPCAP` | atomos-testd, setpriv |
| `CAP_SETUID` | atomos-testd, id, mount, nmcli, runuser, setpriv, zfs |
| `CAP_SYS_ADMIN` (noaudit) | atomos-testd and most programs it ran |
| `CAP_SYS_CHROOT` | nsenter |
| `CAP_SYS_MODULE` | busybox, ip, iw, modprobe, rmmod |
| `CAP_SYS_PTRACE` (noaudit) | atomos-testd, cat, nsenter, readlink, ss, sysctl, systemctl |
| `CAP_SYS_RAWIO` | smartctl |
| `CAP_SYS_RESOURCE` (noaudit) | atomos-testd, atomos-pools, systemd-run's children |
| `CAP_SYS_TIME` | atomos-testd |
| `CAP_SYS_TTY_CONFIG` | dumpkeys, loadkeys |

None other of the kernel's 41: no `CAP_KILL`, `CAP_SYS_BOOT`,
`CAP_SYS_NICE`, `CAP_IPC_LOCK`, `CAP_SYSLOG`, `CAP_WAKE_ALARM`,
`CAP_LINUX_IMMUTABLE`, `CAP_SETFCAP`, `CAP_MAC_OVERRIDE`,
`CAP_AUDIT_READ`, `CAP_CHECKPOINT_RESTORE` among them.

**Address families:** `AF_UNIX`, `AF_INET`, `AF_INET6` (dig, sshd's own
test), `AF_NETLINK` (the daemon, ip, iw, getent; the audit's netlink
among them) and `AF_PACKET` (the daemon, busybox, nmap); no other.
**Added 2027-01-02** (the coordinator's ruling of that morning): the
claims' unit also asks the kernel for `AF_BLUETOOTH`, which this
measurement did not see opened -- the claim `hardening:bluetooth/no_socket`
(decision 0406, REQ-PERIPHERAL-133) asks a socket of family 31 so that
the kernel's `EAFNOSUPPORT` is its witness, where the unit's own filter,
answering as the kernel does, is none. It is named by the kernel's word
in the unit alone, never a family of the manifest's list or one a
project's service is granted. Its families and the daemon's count of the
kernel's answer under its filter are one list since the coordinator's
ruling of that day, (a): `atomos_program_manifest::facts::claims_passed`.

**What the baseline's other walls refuse,** each seen:

- `mount` and `umount` (path_mount, umount2), `unshare` and `setns`
  (atomos-testd, ip, nsenter, busybox, nmap), `bpf` (the daemon),
  `finit_module` (modprobe), `swapoff`, `sethostname` (hostname),
  `clock_settime` and `clock_adjtime` (the daemon);
- a page mapped written and run at once (`mmap` with `PROT_EXEC` and
  `PROT_WRITE`: grep, its compiler of a pattern);
- `mount` run as a user asking `CAP_SETUID`, as its set-user-ID program
  does; `chmod` asking `CAP_FSETID`, a set-ID mode given;
- files made with the mode 0666 asked under `/run/atomos-probe` (the
  world's authority and zone, pages, a probe) that other users and
  services read;
- devices opened: the disks (`/dev/vd*`, `/dev/nvme*`, `/dev/sda`),
  loop devices and their control, mapped devices, zram, `/dev/zfs`, the
  TPM's `/dev/tpmrm0`, its ports (`/dev/vport*`,
  `/dev/virtio-ports/de.ts13.atomos.testd`), the serial lines, `/dev/tty`.

Not seen: `personality`, `ptrace`, `sched_setscheduler` or
`sched_setattr`, `perf_event_open`, `reboot`, `kexec_*`, `swapon`
(swapon ran, and asked no swap), `pivot_root`.

### The stand-in for Setup, `atomos-test-setup.service` and `atomos-test-setup-nv.service`

In 157 tests (both units, or the NV indices' alone where the machine
takes no vault). Capabilities: `CAP_DAC_OVERRIDE` (both: the TPM's device,
`/dev/tpmrm0`, is its group's, `tss`) and `CAP_SYS_ADMIN` (the seal's
unit alone). No socket. One device, `/dev/tpmrm0`. Files written under
`/efi/EFI/ATOMOS/vault` on the ESP (`master`, `unlock`, `escrow`,
`vault.tpm`, each by a temporary file renamed over it), by the seal's
unit alone; the NV indices' unit wrote no file. Nothing else of the list
above.

### The access points, `atomos-test-radios.service`

One test of the tier lays it,
`a_machine_joins_its_wlan_through_an_access_point_the_test_stands_for`
(`crates/atomos-cli/tests/qemu.rs`), which passed under the probe (part
p3d, atomos-build18): 365 records over both its boots and its
disturbances, the first boot's 274 read from its machine's serial log
while it ran, the same set. Capabilities: `CAP_NET_ADMIN` (ip, iw, wpa_supplicant),
`CAP_NET_RAW` and `CAP_SYS_MODULE` (wpa_supplicant), `CAP_SETPCAP`
(setpriv), `CAP_SYS_ADMIN` (ip, iw, setpriv, wpa_supplicant). Families:
`AF_UNIX`, `AF_INET`, `AF_NETLINK`, `AF_PACKET`. `ip netns` made
`/run/netns`, mounted each namespace there (`mount`, `umount`) and
entered it (`unshare`, `setns`). One device beyond the standard ones,
`/dev/rfkill`, read. Files written: the access point's configuration and
its PID's file under `/run`. Nothing else of the list above.

## Reading

- **Each case is bounded to what the kernel recorded it using,** and the
  unit module's case for the test says so (`Tester::capabilities`,
  `families`, `devices`, `writes`). The claims' daemon keeps 25 of the
  kernel's 41 capabilities and five families; the seal's stand-in two
  capabilities, no family, no network, one device and the ESP to write;
  the NV indices' stand-in one capability, no family, no network, one
  device and nothing to write; the journal's
  hand-over none and `AF_UNIX` (its socket to journald, as before).
- **The access points keep the most of the baseline:** five
  capabilities, four families, `/dev/rfkill` read under the closed
  policy; they lift the mount namespace's walls -- `ProtectProc=` and
  `ProcSubset=` among them, since a namespace of the unit's own would keep
  `/run/netns`'s mounts from the claims' daemon, which takes an access
  point off the air there --, `RestrictNamespaces=` and the system call
  filter for `ip netns`, and `ProtectKernelModules=` for the module
  wpa_supplicant asks for.
- **Each lift of the baseline is one a record or a claim asks,** said in
  the unit with its reason (`Tester::lifted`). The claims' daemon lifts
  every wall but `RemoveIPC=`, `RestrictRealtime=`, `LockPersonality=`
  and `SystemCallErrorNumber=`; that is what a checker of the whole
  machine is: it mounts, enters namespaces, sets the clock and the
  machine's name, loads modules, maps a page written and run (grep),
  makes files others read, and runs the machine's programs as their
  users, set-user-ID ones among them. One lift is argued from a claim
  rather than recorded: `SystemCallArchitectures=native` would refuse the
  32-bit program `hardening/command_line.rs` runs to show the kernel
  refuses it -- before the kernel, under the breaker that lets the
  kernel run it, so that the breaker would no longer break the claim.
- **Setup's stand-ins lift no wall.** The seal's keeps
  `ProtectSystem=strict` and is granted the ESP, where it writes the
  device's key, by `ReadWritePaths=/efi` (the coordinator's decision 3 on
  the review of 2026-12-31); the NV indices' unit, which wrote nothing and
  asked for `CAP_DAC_OVERRIDE` alone, is a case of its own
  (`Tester::IndicesStandIn`) with that one capability. Both keep the rest
  of the baseline, `/dev/tpmrm0` their one device under
  `DevicePolicy=closed`.
  **Amended 2027-01-01:** the seal's unit is granted the disks' drivers
  too (`block-sd`, `block-virtblk`, `block-blkext`). The stand-in begins
  the ESP's machine record as Setup does (decision 0304 §3), by the disk's
  GPT and the partition's own sectors, which the record above does not
  show; on 83708e0baaf the closed policy refused it the disk, no record
  was begun, and `early_sealed::` was red twice.
- **The record holds what the probe itself did** at each unit's start --
  its writes to tracefs, and the checks of the capabilities those asked
  -- among the unit's own: a unit's own process makes them before the
  record is filtered to its tree. The stand-in's unit of NV indices, which
  ran the same probe, asked for nothing but `CAP_DAC_OVERRIDE`, which its
  TPM's device asks too: the probe adds no capability of its own.

## What the sources do not say

- Every system call outside the probe's list: the filter's lift is
  argued from the calls listed above, not from the whole set.
- A test the tier does not run; a claim's breaker the tier does not
  break.
- The 40 tests whose workspace ended under the probe without a record
  of any unit (34 passed, 6 failed): their machines lay no test unit --
  Setup's medium, a build alone, the boot menu's order -- or keep their
  serial lines outside the workspace the harness's hook reads; and the
  tests that ended without a workspace (the commit tier's skips, as the
  long run; checks of a function alone; four that failed under the
  probe, `apparmor::` twice, `screen_console::two_arms...` and
  `slot_reads::`); three of `warmed::`'s gates, which build and boot no
  test image; and `started::the_desktop_s_apps_starts_measured_warm_cold_and_under_load`,
  cut short by the fourth part's bound (exit 124) while it ran, which
  left no record. The record says nothing of them.
- What a machine booted beside the one a test tests answers after that
  one's run ends: the harness takes its neighbours down once the tested
  machine's run is waited for (`atomos-cli`'s `testing/booting.rs`, "the
  neighbours down once it is waited for"), and never waits for their own
  claims' summary. So a neighbour's claims are counted only where its
  daemon ends first.
  `backed_up::a_hub_pulls_its_machine_raw_and_the_machine_restores_from_it_read_whole`
  shows it: `files`, booted beside `keeper` in the run that tests
  `keeper`, answers 356 claims within its first 100 s, then waits for the
  hub to hold its backup (`backup:restorable/data`, `backup:moment/data`)
  and is taken down with `keeper`'s run before its summary -- on the
  block's base as on its final tree, each run alone (the review of
  2026-12-31, interdiff round 1). One earlier run of the base, where
  `files` ended first, counted its summary: 12 machines against 11.

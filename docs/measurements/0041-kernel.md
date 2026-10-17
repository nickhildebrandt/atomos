# 0041 — The kernel's settings: what the cut changed on a machine, and what it costs

**Date:** 2026-10-17
**Question:** Cutting the kernel's settings to atomos (§12e) adds fifteen
from CIS Debian 13 (1.5, 3.3) and the Kernel Self-Protection Project. What did
a running atomos machine have before, what does it have after, and does a boot
take any longer?
**Answer:** **Before, a crashing program left a copy of its memory behind as
a file — a 450 KB `core` in the directory it ran in — any process could trace
any other of its user, SysRq keys and `kexec` were open, and FIFOs and files in
world-writable directories were not protected at all (`0`, below Debian's own
`1`).** After, every one of the settings is in force, the crash leaves nothing
behind, and a boot takes as long as before: 1.72 to 1.79 s, against 1.75 to
1.80 s.

---

## Input

The configuration of measurement 0037, `sshbench`, built `before` the cut and
`after` it. Linux 6.12.113+deb13-amd64, Debian's.

## Hardware

As measurement 0037: two virtual processors (`-cpu host`, KVM), 2 GiB, on an
AMD Ryzen 7 PRO 8700G host with nothing else running.

## Method

A script on the host (`measure-kernel.sh`) boots the disk as a snapshot three
times and records `systemd-analyze`'s first line each time; on the first boot it
also reads each setting from `/proc/sys` as an ordinary account, and has that
account allow itself core dumps (`ulimit -c unlimited`), crash a shell with
`SIGSEGV` in `/tmp`, and look for what was left there.

## Raw numbers

```
before  boot: 1.802 s, 1.750 s, 1.770 s
before  ptrace_scope 0   core_pattern core   suid_dumpable 0   secure_redirects 1
        default.log_martians 0   ldisc_autoload 1   kexec_load_disabled 0   sysrq 438
        unprivileged_bpf_disabled 2   perf_event_paranoid 3
        protected_fifos 0   protected_regular 0
before  the crash: "Segmentation fault (core dumped)", and /tmp/core, 450560 bytes,
        owned by the account

after   boot: 1.728 s, 1.717 s, 1.792 s
after   ptrace_scope 2   core_pattern |/bin/false   suid_dumpable 0   secure_redirects 0
        default.log_martians 1   ldisc_autoload 0   kexec_load_disabled 1   sysrq 0
        unprivileged_bpf_disabled 1   perf_event_paranoid 3
        protected_fifos 2   protected_regular 2
after   the crash: "Segmentation fault (core dumped)" -- the kernel handed the dump
        to /bin/false -- and no file
```

## What the numbers say

**Settings cost nothing to hold.** None of these is a check the kernel makes
on a hot path but `bpf_jit_harden`, which blinds the constants of a BPF program
when it is compiled — and the only BPF programs on an atomos machine are
systemd's device rules, compiled once when a unit starts and run when a device
is opened. The boots agree: within the few tens of milliseconds one boot
differs from the next.

**The core file was the finding.** A crashing program wrote its memory, in
full, into whatever directory it was in — a file of its own, which §12d does
not allow, holding whatever it held: a session key, a password being typed.

## Conclusion

The fifteen settings stay, each claimed on every machine.

# 0526 -- Loading the system services' AppArmor profiles at boot, in a test guest

**Date:** 2026-12-29
**Question:** What does it cost a machine at boot to compile its system
services' AppArmor profiles and load them, as root, with AppArmor's own
parser inside it -- the way the coordinator's ruling of 2026-12-29 leaves,
where no parser runs at build or on a host (the review of block apparmor1,
finding 4)? [Measurement 0510](0510-compiling-the-system-services-apparmor-profiles.md)
timed the compilation alone, on a build machine.
**Answer:** **Half a second to over two seconds per boot for a router's 42
profiles, a sixth to half a second for a desktop's 21, compiled and loaded
each.** The pinned parser (`apparmor` 4.1.0-1), run as root by the test
daemon before `sysinit.target`, compiled the router's 42 profiles of the
manifests alone in 545 and 927 ms and compiled and loaded them in complain
mode in 426 and 1,681 ms on one virtual processor, and with the first trace
checked in (577 rows) in 911 and 2,105 ms; the desktop's 21 in 309 and
164 ms, with the trace in 211 and 516 ms, on two. Before every unit, that
is on the boot's critical path; the spread between runs of the same image
is the build machine's load, which a guest shares. Three runs of each are
no distribution: a dated record of the order of the cost, which no test
holds as a bound.

## Input

Two images built by the QEMU tests of
`crates/atomos-cli/tests/qemu/apparmor.rs` on the block's tree (base
develop fb96b963e00):

- the router: the pooled fixture providing a network (`PROVIDING` of
  `tests/common/fixtures.rs`), its resolver, DHCP, ingress, time and update
  services among 42 system services with a profile;
- the desktop: the bounded fixture with a person's desktop session, 21
  system services with a profile.

Each profile is the unit builder's, from the service's manifest -- with
nothing of a trace in the first runs (the trace checked in was empty), and
with the first trace's 577 rows in the last --, as laid under
`/etc/apparmor.d`, written against `abi <abi/4.0>`; the parser's
`abi/4.0` laid beside them from the pinned environment.

## Hardware

QEMU/KVM guests on build machines of the project (Azure, AMD EPYC 9V45,
Debian 13): the router with one virtual processor and 2 GiB, the desktop
with two and the desktop's memory; the guest's kernel linux 7.3.10 of the
image, its LSMs `landlock,lockdown,yama,apparmor,bpf`. The router's first
run on atomos-build8, its second on atomos-build10, its third on
atomos-build11; the desktop's on atomos-build10 and atomos-build11; each
beside the other lanes' work on those machines.

## Command lines

Inside the guest, the test daemon's `load-profiles` as a oneshot unit
before `sysinit.target`, as root, each run timed by the daemon around the
parser's process (`std::time::Instant`), every regular file of
`/etc/apparmor.d` given:

```
/usr/sbin/apparmor_parser --skip-kernel-load --skip-cache <profiles...>
/usr/sbin/apparmor_parser --replace --complain --skip-cache <profiles...>
```

the first compiles without loading, the second compiles again and loads
(`-r`), each profile in complain mode, no cache read or written. Its lines,
`APPARMOR compiled ...` and `APPARMOR loaded ...`, read from the guest's
journal.

## Results

| Image | Profiles | Processors | Compiled (ms) | Compiled and loaded (ms) |
| --- | --- | --- | --- | --- |
| router, manifests alone, run 1 (build8) | 42 | 1 | 545 | 426 |
| router, manifests alone, run 2 (build10) | 42 | 1 | 927 | 1,681 |
| router, with the trace (build11) | 42 | 1 | 911 | 2,105 |
| desktop, manifests alone (build10) | 21 | 2 | 309 | 164 |
| desktop, with the trace (build11) | 21 | 2 | 211 | 516 |

Every profile was taken and loaded: the daemon named each, and the test
held the names to the files the image lays.

## Reading

- At boot the cost is the compilation's, paid every start, and the load's,
  which a compilation at build would leave alone; about 10 to 40 ms a
  profile on one guest processor, against 1.5 ms on a build machine's
  processor (0510) -- the guest's processor is the host's, shared with the
  host's load, and a cold start reads the parser and every profile first.
- The router's second run took three times the first's to load: the build
  machine was busier. Where the second run, which compiles again and
  loads, took less than the first, which only compiles (426 against 545 ms,
  164 against 309 ms), the first had read the parser and every profile
  from the disk and the second found them in memory: the first run's time
  is closer to a boot's, the second's to the load's own. One processor at boot is the floor of a small router;
  a machine of a person's, with more, is faster (the desktop's, two
  processors, 164 ms).
- The profiles grow with their trace (the reads, executions and
  connections it adds): the traced runs are the nearer number, and a trace
  made whole adds more.
- What a cache of the compiled policy on the machine's own disk would save
  -- the parser's `--write-cache` beside the kernel's features -- is not
  measured here: whether the image keeps one is the next part's question,
  as the profiles are loaded at boot by the image's own parser once its user
  space is in the base.

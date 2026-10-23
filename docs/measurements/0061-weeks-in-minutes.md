# 0061 — Weeks in minutes

**Date:** 2026-10-23
**Question:** The long run (Q-188) is "a machine living weeks with its clock
stepped and its load replayed; nothing fills up -- well under half an hour".
Stepping the wall clock leaves behind what keeps time on the monotonic clock
-- a renewal checked every ten minutes, a poll every so many seconds. QEMU's
`icount` with `sleep=off` runs a machine on a virtual clock that leaps to its
next timer whenever its processor idles, every clock inside together. How
fast does a booted atomos machine's virtual time pass that way?
**Answer:** **About 32 times real time, idle: a virtual hour in 110 s.** The
machine wakes about once a second of its own time, and each wake is a
few tens of milliseconds of emulated processor. Two weeks would take ten
hours and a half; a day, three quarters of an hour. Booting takes 3 min 26 s
instead of 25 s, the processor emulated rather than KVM's.

---

## Input

The image of the containers' router of the acceptance tests -- `boxes`, as
the measurement copy of 0058 to 0060 has it -- made for a test and kept by a
run of `atomos test`, with an operator's test that writes its clock to the
kernel log every five minutes. Started from that run's disks, its vault
opened by the hypervisor from the run's credential, with no network card:
nothing on the wires, so that what is measured is the machine alone.

## Hardware

An AMD Ryzen 7 PRO 8700G, 8 cores and 16 threads, 60 GiB, Linux
6.12.107+deb13-amd64; QEMU 10.0.13, TCG on one host thread.

## Method

```text
qemu-system-x86_64 -accel tcg,thread=single -icount shift=auto,sleep=off \
    -cpu max -machine pc -display none -nodefaults -no-user-config -m 2048 \
    -drive if=pflash,format=raw,unit=0,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd \
    -drive if=pflash,format=raw,unit=1,file=vars.fd \
    -chardev file,id=serial,path=serial.log -serial chardev:serial \
    -drive if=none,id=disk,format=qcow2,snapshot=on,file=image.qcow2 \
    -device virtio-blk-pci,drive=disk,addr=0x02 \
    -drive if=none,id=start,format=qcow2,snapshot=on,file=image.start.qcow2 \
    -device virtio-blk-pci,drive=start,bootindex=0,addr=0x1f \
    -smbios type=11,path=vault.credential
```

`-cpu max` because everything atomos compiles assumes x86-64-v3, which TCG's
`max` has. Every 55 s of the host's, the last kernel timestamp the serial log
holds -- the machine's own time since it started.

## Raw numbers

| The host's seconds | The machine's |
| ---: | ---: |
| 93 | 78.8 |
| 148 | 135.0 |
| 203 | 185.9 |
| 258 | 944.9 |
| 313 | 3,633.0 |
| 423 | 7,217.1 |

systemd: "Startup finished in 15.608s (kernel) + 3min 10.414s (userspace) =
3min 26.022s", much of it waiting for networks that have no card. From 3,633
to 7,217 the machine logged nothing -- chrony asked its unreachable servers'
names once an hour -- and the host took 110 s for the hour: 32 to 1.

The operator's test wrote its clock once, at boot; its loop did not write
again, which this measurement did not need and did not look into.

## What it decides

- **Virtual time does not make weeks of minutes**: a day takes three
  quarters of an hour of an idle machine's, two weeks ten hours and a half,
  load not counted. It is the faithful way -- every clock inside together --
  for a run of days in the nightly tier.
- **How the long run makes its weeks is the owner's to decide**: Q-266.

## What is not measured here

What wakes the machine once a second, and whether the kernel's or systemd's
settings of a machine under test could make it sleep longer; a machine with
load; and the world beside it, the prober, which runs on real time.

# 0516 — A fixed `icount` shift

**Date:** 2026-12-28 and 2026-12-29 (block longrun)
**Question:** On QEMU's virtual clock every image of the example library
failed the long run's first round of claims, before any leg was lived
(docs/planning/the-long-run.md, Rule 3.4), and the failures were bounds
inside the machine: testd's patience with a claim, a claim's own
`timeout`, an attacker's time, a service's watchdog, NetworkManager's
lookup of a caller. With `-icount shift=auto` QEMU keeps the machine's
clock beside the host's, so the emulated processor does in each of the
machine's seconds a twentieth of what it does on KVM. Does a fixed shift
-- each instruction a nanosecond of the machine's own time, `shift=0` --
let those bounds hold, and what does it cost the host?
**Answer:** **It lets most of them hold, and atomos takes `shift=0`.** On
the same four images the failures inside the machine went from 4 to 3
of 246 (ci's runner), 9 to 4 of 260 (lobby's kiosk01) and 6 to 2
(office's gw01, by the part of its round read), and studio's router, whose line never came
up on `auto`, dialled it at 63 s of its own time: `networks:pppoe_dials_
with_its_password` held. Every hardening claim held that failed on `auto`
for testd's 60 s, and `exhaustion:disk_fill`, `fork_bomb`, `thread_bomb`
and `log_flood` held where they had failed. What is left is not the
pace: the attack round's bound on an attacker (52 s) and on the base's
stall (200 ms), the kiosk's compositor missing its 10 s watchdog under an
attack, the prober's own waits (nmap's 20 s, NTS's 10 s, 30 s a claim), and
faults of the images. The host pays where the machine works: its own clock
passes at some 0.08 of the host's then, so a round that asks every claim
took studio's router 154 min 55 s of the host's for some 740 s of its own,
where `auto` gave up sooner; ci's runner and lobby's kiosk01 took less
than on `auto` (12 min 39 s for 16 min 18 s, 19 min 42 s for 27 min 22 s).

---

## Input

The long run of each image as `crates/atomos-cli/tests/qemu/aged.rs` asks
it (`atomos test` on the virtual clock, every disturbance, the breaking
run left out), on develop `0e1ce673f80` with the block longrun staged:
the images ci's `runner`, lobby's `kiosk01`, studio's `router` and
office's `gw01` of `examples/`. The machine under test on TCG, the
prober on KVM.

## Hardware

Build VMs of the coordination's pool, Azure, each of 64 processors, as
measurement 0166's; QEMU 10.0. Each run on whichever VM the pool gave it,
so two runs of one image may have run on two VMs.

## Method

```
ATOMOS_TIER=release vm-qemu.sh <the worktree> -- -p atomos-cli --features qemu \
  --test qemu -- aged::the_example_<example>_<machine>_lives_the_long_run --exact --nocapture
```

once with QEMU's emulated processor as develop had it,
`-accel tcg,thread=single -icount shift=auto,sleep=off -cpu max`, and once
with `shift=0,sleep=off` (`crates/atomos-qemu/src/machine/arguments.rs`).
What failed is read from each run's summary and from the machine's console
(`TESTD failed` lines, `TESTD summary`); the time of the round from
`atomos test`'s step "Wait for its answers to what is asked from inside".
office's gw01 on `shift=0` was read from its console at 432 s of its own
time: its follower here was bounded below its round and stopped it there.

## Raw numbers

| Image | Shift | Failed inside | The prober | The round from inside | The test |
| --- | --- | ---: | --- | ---: | ---: |
| ci runner | `auto` | 4 of 246 | none | 16 min 18 s | 1,090 s |
| ci runner | `0` | 3 of 246 | none | 12 min 39 s | 826 s |
| lobby kiosk01 | `auto` | 9 of 260 | 1 wire | 27 min 22 s | 1,891 s |
| lobby kiosk01 | `0` | 4 of 260 | 1 wire | 19 min 42 s | 1,328 s |
| studio router | `auto` | its line never up | waited for the line | 42 min 57 s | 3,943 s |
| studio router | `0` | 9 of 516 answered | 98 answered, 28 failed | 154 min 54 s | 9,862 s |
| office gw01 | `auto` | 6 of 497 | 46 of 46 | 70 min 45 s | 4,492 s |
| office gw01 | `0` | 2 by 432 s of its own | 46 of 46 | -- | -- |

"Failed inside" is the run's summary where it said one (`error: 9 of
260 claims about ... do not hold`): every claim of the run, the image's
258 lines and the two it adds of its own. On `auto` one of lobby's
kiosk01's nine is none of the image's 258, whose listing names the other
eight (five below, three among those failing on `0`); on `0` its four
are all the image's. office's gw01, cut before its summary, is counted
from its console's listing, of the image's 497.

What failed on `auto` and held on `0`:

- ci's runner: `exhaustion:disk_fill`.
- lobby's kiosk01: `hardening:modules/needs_met`,
  `hardening:stops_reach_their_services`, `exhaustion:fork_bomb`,
  `thread_bomb` and `log_flood`.
- office's gw01: `exhaustion:log_flood`, `disk_fill`,
  `hardening:stops_reach_their_services` and `modules/needs_met`.
- studio's router: the keyring's call letting NetworkManager dial
  `uplink`, refused on `auto` ("Unable to determine UID of the request",
  246 s) and taken on `0` (63 s), and with it the line, the world, and
  `networks:pppoe_dials_with_its_password`.

What failed on `0`:

- ci's runner: `time:synchronised` and `time:synchronised_target` (its
  time servers are in no world `atomos test` gives it) and
  `exhaustion:file_descriptors` ("the attacker still advanced after 52
  seconds").
- lobby's kiosk01: `layers:lower_layers_serve`, `exhaustion:memory_bomb`,
  `file_descriptors` and `memory_files`, each "the base did not keep
  serving": the compositor (`atomos-kiosk.service`, `WatchdogSec=10s`)
  missed its watchdog under the attack and was started again, and
  `atomos-kiosk-console.service` of the base, `PartOf=` it, with it.
- studio's router: `backup:endpoint`, four `backup:*/state` ("Unit
  atomos-pool-key-state.service not found"), `exhaustion:disk_fill` ("never
  filled the pool, within 60 seconds"), `file_descriptors` (52 s),
  `memory_bomb` (the base stalled 7,674,463 µs, more than 200,000) and
  `memory_files` (the kernel killed two processes of the base); the
  prober's `firewall:closed/*` and `routes/*` (nmap's `--host-timeout
  20s`), `time:nts_served/*` and `nts_audited/*` (10 s), and
  `ingress:dhcp_flood/guests` and `dhcp_flood_spoofed_source/guests`.
- office's gw01, by 432 s: `exhaustion:memory_bomb` (623,626 µs) and
  `file_descriptors` (52 s).

## Conclusion

`-icount shift=0,sleep=off` for every machine on the emulated processor.
A bound inside the machine is a span of its own time, and with `shift=0`
that time passes at the pace of its processor's work, as on hardware of a
billion instructions a second, where `auto` held it to the host's and left
the work a twentieth of the span. Idle, the clock still leaps to the next
timer (`sleep=off`, measurement 0061), so the long run's legs age as
before.

What the shift cannot do, and is left to others:

- A bound on the world's side, the prober's, is the host's real time,
  while the machine answers at its own pace: those waits are to be
  stretched by the factor the prober is handed (`slower`), as its wait
  for the machine to arrive is.
- A bound that is a measured property of a processor's speed -- the base's
  stall under a memory bomb, an attacker's progress per second -- is not
  judged by an emulated processor as by hardware.
- The cost of a round on the host: a round that asks every claim again
  after each of fourteen disturbances takes studio's router some fourteen
  times 2.5 hours, so the night is not held by asking every claim after
  every disturbance (docs/planning/the-long-run.md, Rule 3.4).

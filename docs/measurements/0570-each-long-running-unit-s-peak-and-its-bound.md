# 0570 -- Each long-running unit's peak, and the bound sized from it

**Date:** 2026-12-30
**Question:** Decision 0411 item 8 has every unit that runs beyond its
start bounded in its tasks and its memory, its memory throttled
(`MemoryHigh=`) above its need with a stated margin over what it was
measured to hold under the example images' claims, and ended
(`MemoryMax=`) only where it parses what an attacker writes. What did each
long-running unit of atomos's own hold at most, and does the margin of
measurement 0193 -- a quarter over the peak, in whole mebibytes -- hold
every one of them below its throttle?
**Answer:** **Yes, for every unit read; a peak is no measure of a unit
held at its throttle, and the keyring is not throttled.** Over 86 QEMU
runs of 2026-12-26 to 2026-12-30 every unit measured stayed below the
throttle its unit now says. The first runs of the claim
`memory:within-bounds`, on 2026-12-31, read the synchroniser of the prober
of `atomos test` at 6,656,000 bytes, above the 6 MiB the runs' 4,743,168
gave it -- and, its throttle raised to 8 MiB to try it, at 8,835,072,
above that too: a peak counts what the kernel takes back at the throttle,
so a unit whose pages fill it peaks a little past whatever throttle it is
given. The raise is undone -- no bound is raised to let a test pass --
and the claim holds a unit to what it holds that the kernel cannot take
back, never to its peak (docs/boot/testd.md, `within-bounds`). The keyring
held 138,223,616 bytes at its most -- 1,174,732 more than measurement 0240
read --: its row in 0240 is raised to this peak, which an image's
requirements count it by; its unit is throttled at nothing, a program
every other unit waits for, whose derivation takes the cost its vault was
made with, up to `Cost::CEILING` (the coordinator's ruling of 2026-12-31). Unbound
held 22,409,216, 49,152 bytes above 0240's reading, inside the quarter of
its share. The units whose need follows from what they do (the drawing
unit, atomos Setup, the signer, the backup's endpoint, the serial line's
password agent, a console's holder) and every unit's `pids.peak` were in
no run of the record, which read memory alone: from this record on, the
claim `memory:within-bounds` reads every bounded service's `memory.peak`
and `pids.peak` against its bounds at the end of each run.

---

## Input

The 86 files below held no prober's console: a green run keeps none. The
synchroniser's row names beside its peak the prober's readings of the two
runs of
`atomos_test_answers_every_claim_an_image_carries_and_fails_on_an_untrue_one`
of 2026-12-31 (lane unitbounds): 6,656,000 and 6,565,888 bytes in the two
boots of the first, throttled at 6 MiB, and 8,835,072 and 8,609,792 in
those of the second, throttled at 8 MiB to try it.

The `TESTD memory unit <unit> <bytes>` lines (`atomos-testd`'s `memory`
line, docs/boot/testd.md) of the guests' consoles kept by the lanes and
QA's gates under `~/tcc/offload-logs` -- the `effect` stage's
`effect-legacy.log` of QA's gates and the `serial.log` of the lanes' QEMU
runs, 86 files of 2026-12-26 to 2026-12-30, at the commits each was run
on. Each line is the unit's peak as systemd keeps it
(`systemctl show --property=Id,MemoryPeak`), every process of the unit
counted, read once every claim of the run had been asked.

## Hardware

The build VMs `atomos-build*` (Azure, 64 threads, 125 GiB), each guest
under KVM with the memory and processors its test gives it.

## Command lines

The files listed, then for each unit the largest value over every file,
and the number of files that name it:

```
grep -l 'TESTD memory unit' <the kept logs> > files.txt
python3 -I agg.py files.txt
```

`agg.py` reads each file, takes every `TESTD memory unit <unit> <bytes>`
line, and keeps per unit the largest bytes and the files it appeared in.

## Raw numbers

| Unit | Runs | Peak, bytes | Bound | Margin |
| --- | --- | --- | --- | --- |
| `atomos-keyring.service` | 86 | 138,223,616 | not throttled (`Memory::Unthrottled`): every unit that needs a secret waits for it, and its derivation takes the vault's cost, up to `Cost::CEILING`'s 4 GiB, one derivation at a time; `TasksMax=69`, `Cost::CEILING`'s 64 lanes and its 5 threads | none: no throttle; `KEYRING`'s share counts it in the requirements |
| `unbound.service` | 63 | 22,409,216 | throttled at 27 MiB (`UNBOUND`'s share) | 5,902,336 bytes, 26 % |
| `atomos-time.service` | 81 | 4,743,168 (the prober's peaked past its throttle, at 6 and 8 MiB alike: what the kernel takes back counted) | throttled at 6 MiB | 1,548,288 bytes, 33 % |
| `atomos-time-serve.service` | 58 | 5,193,728 | throttled at 7 MiB | 2,146,304 bytes, 41 % |
| `atomos-time-steer.service` | 81 | 2,662,400 | throttled at 4 MiB | 1,531,904 bytes, 58 % |
| `atomos-dyndns.service` | 49 | 4,771,840 | throttled at 6 MiB | 1,519,616 bytes, 32 % |
| `atomos-node-health.service` | 46 | 2,785,280 | throttled at 4 MiB | 1,409,024 bytes, 51 % |
| `atomos-power.service` | 45 | 2,764,800 | throttled at 4 MiB | 1,429,504 bytes, 52 % |
| `atomos-ssh-host-key-agent.service` | 84 | 5,029,888 | throttled at 6 MiB | 1,261,568 bytes, 25 % |
| `atomos-kea@private.service` | 16 | 4,173,824 | throttled at 64 MiB | 16 times its peak |
| `atomos-kea@voice.service` | 16 | 4,169,728 | throttled at 64 MiB | 16 times its peak |
| `atomos-kea@office.service` | 5 | 3,297,280 | throttled at 64 MiB | 20 times its peak |
| `atomos-lease-names.service` | 21 | 7,544,832 | throttled at 9 MiB, ended at 64 MiB, a parser of the names clients give | 1,892,352 bytes, 25 % |
| `atomos-feeds.service` | 62 | 3,579,904 | throttled at 80 MiB, ended at 512 MiB, a parser of the threat feeds' lists | the throttle from what it does (DB-IP's 29.6 MB held whole, which no run read), not its peak |
| `atomos-reflect@mdns.service` | 14 | 2,490,368 | throttled at 3 MiB, ended at 64 MiB, a parser of any device's mDNS | 655,360 bytes, 26 % |
| `atomos-reflect@ssdp.service` | 14 | 2,465,792 | throttled at 3 MiB, ended at 64 MiB, a parser of any device's SSDP | 679,936 bytes, 28 % (the mDNS instance's need) |
| `atomos-ingress-clients.service` | 21 | 2,621,440 | throttled at 4 MiB, ended at 64 MiB, a parser of the leases' names clients give | 1,572,864 bytes, 60 % |
| `atomos-update-networks.service` | 40 | 2,633,728 | throttled at 4 MiB | 1,560,576 bytes, 59 % |

The units throttled at 4 to 7 MiB are sized from the peak by the rule
(`atomos_program_manifest::spared`, the one `Measured::share` sizes an
image's requirements by): the peak and a quarter of it, up to the next
whole mebibyte -- the steerer, the host key's agent and the check of a
version's networks among them since the second review of 2026-12-31,
which found them kept at the 32 or 64 MiB they were ended at before.
Kea's instances keep 64 MiB, the size of what their leases may hold:
each is many times its peak, and the build holds every unit of the workload below the workload's own
throttle at the image's least memory
(`unit-at-the-workload-s-throttle`). A parser of hostile input is
throttled at its need as every other unit is, and ended above it at the
largest input it takes, never at its peak (the review of 2026-12-31,
finding 4): a burst of what it parses slows it before anything ends it.

## The runaway's sibling

The room an image's least memory keeps above its largest service's
throttle for the units beside it (`SERVICE_SIBLINGS_ROOM`, the
coordinator's ruling on unitbounds' interdiff review of 2026-12-31) is
sized from what the sibling of `exhaustion:runaway_service` takes beside a
service at its bound, by the rule above.

- **The run:** the tenth run of lane unitbounds of
  `atomos_test_answers_every_claim_an_image_carries_and_fails_on_an_untrue_one`,
  2026-12-31, on `atomos-build16`: the gateway example's image as it
  ships, booted by `atomos test` with the memory the test gives it (15,126,708
  kB free and 15,343,124 kB available at the reading). Its consoles are kept
  at `~/tcc/offload-logs/evidence/atomos-unitbounds-qemu-20261231T175007-322202`
  (`atomos-qemu-bcb766-a8ad4cae640d/consoles/7/1000446/broken/image.serial.log`);
  the line read is its 25159th, at the guest kernel's 2137.09 s.
- **What was read:** the claim's own line once the runaway stood at its own
  throttle, between the sibling's requests, in the breaking round's
  mended ask -- "its memory.high 268435456, holding 268288000; ...
  workload.slice 270221312". The workload's `memory.current` less the
  runaway's: 270,221,312 - 268,288,000 = 1,933,312 bytes, the held echo at
  rest and what the kernel keeps for the two units.
- **The sibling's most:** that, and the 67,108,864 bytes the held echo
  takes for each request it answers (`REQUEST_HELD`, 64 MiB): 69,042,176
  bytes.
- **The room:** that with a quarter to spare, up to the next whole
  mebibyte (`spared`): 86,302,720 bytes, held at 87,031,808 -- 83 MiB.
  testd's `a_held_echo_fits_the_room_left_beside_a_service_at_its_bound`
  holds the constant to this sum and to these figures.
- **What the room raises an image's least memory by** (the coordinator's
  ruling 3, 2027-01-01): `requirements::held_to` over every example
  machine, as written and with one plain `services:` entry at its default
  (the studio intranet's, which says no `memory_needed`) added where it
  runs none, once with the room and once with it set to nothing -- a
  throwaway test of lane unitbounds on a build VM, 2027-01-01, kept in
  no tree. As written, no example's least memory moves: the one machine
  that runs a service, the studio's intranet, is held at 16 GiB by what
  else it holds. With one plain service:

  | Kind of machine (examples) | As written | One plain service, no room | With the room | Rises by |
  | --- | --- | --- | --- | --- |
  | Gateway (office/gw01, company/gw-berlin, gw-vienna, gw-zurich, studio/router) | 1 GiB | 1.25 GiB | 1.5 GiB | 256 MiB |
  | Desktop and kiosk (laptop-desktop/kq7zvx, lobby/kiosk01) | 1 GiB | 4 GiB | 4.5 GiB | 512 MiB |
  | Laptop (company/laptop, studio/desk) | 768 MiB | 1.25 GiB | 1.25 GiB | nothing |
  | Runner and small file server (ci/runner, studio/files) | 1 GiB | 1.25 GiB | 1.25 GiB | nothing |
  | Large file server and intranet (company/files, office/files, studio/intranet) | 16 GiB | 16 GiB | 16 GiB | nothing |

## Conclusion

- The quarter of measurement 0193 holds every unit read below its
  throttle; a unit sized by it is throttled only past a quarter more than
  the most it took in any run. A peak is no measure of what a unit needs
  once it reached its throttle: the prober's synchroniser peaked a little
  past 6 MiB and past 8 MiB alike, what the kernel takes back at the
  throttle counted. `memory:within-bounds` holds a unit to what it holds
  that the kernel cannot take back.
- The keyring's peak moved by 0.9 % between measurement 0240 and these
  runs, which its old share absorbed with 0.14 % to spare. Its share now
  stands on this record's peak; its unit is not throttled.
- What no run here read -- the six units sized from what they do, and
  every unit's tasks -- the claim `memory:within-bounds` reads on every run
  from now on, and fails where a unit took more than its bounds let it.

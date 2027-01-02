# 0436 -- What QEMU holds beside a guest, and when a guest holds all it is given

**Date:** 2026-12-26
**Question:** When an acceptance test's machine is given `-m` mebibytes,
how much of the host does its QEMU hold, from when on, and what does it
hold of its own beside the guest's memory; and why did train N's effect
run on atomos-build23 (251 GiB, no swap) run the host out of memory
(roadmap M0.493)?
**Answer:** **A guest holds the whole of what it is given within seconds
of its start, and its QEMU and its TPM's emulator 45 to 85 MiB beside it.**
atomos images boot with `init_on_free=1` (the kernel hardening's command
line, `atomos_config::expectations::kernel_command_line`),
whose kernel clears every page of its memory as it hands it to its
allocator ("mem auto-init: clearing system memory may take some time..."
on every console): a plane machine given 16384 MiB held 16422 to 16426
MiB of the host within ten seconds of its start, each of the three times
the test booted it, and held them until it ended; with the host's
transparent huge pages every one of them a huge page. QEMU's own beside
the guest -- the resident memory less the memory given -- was 37 to 42
MiB for a machine with no screen and 48 to 78 MiB for a desktop with a
display adapter; the TPM's emulator 7 to 8 MiB. On atomos-build23 about fourteen such
machines and their probers started within five minutes, the host's
AnonHugePages rising from nought to 233 GiB and MemAvailable falling to
4.6 GiB; nothing counted the machines -- the stage's admission charged
each test its history's peak, 10 GiB where the host had none, against
what was free as the stage started -- and the scope the stage laid its
tests in lay in the user manager's `app.slice`, outside the run's slice
and its bound.
**Consequence:** a machine is reserved at the whole memory it is given
and its QEMU's own -- 64 MiB, the most measured of a machine with no
screen and its TPM rounded up to a whole sixteen, and 32 MiB more for a
display adapter (`atomos_qemu::reservation::needed`); its run admits it against
what the host has free and what every bounded group above the run has
left, beside what granted machines' QEMUs do not yet hold
(`atomos_ci::admission::room`); the stage's scope is created in the run's
own slice (`ci/legacy.sh`'s `delegated_scope` then; the driver's
`control-groups scope`, `atomos_ci::control_groups::scope_asked`, since
2026-12-30). No share of a machine's
memory is left uncounted on the grounds that a guest touches it later:
it touches it first. **Keeping a tenth of the host free is not met by this,
nor by any fixed bound tried** (M4, M5 below, both run without the
machines' reservation, which a fault of the stage's left unread): it is block
05-admissionowners', by memory pressure.

## Hardware

Every run was on an Azure build VM of the same size: AMD EPYC 9V45, 64
threads, 251.7 GiB of memory, no swap, Debian's kernel
6.12.122+deb13-cloud-amd64, `/srv/work` on XFS over a software RAID
(`/dev/md127`) of local NVMe disks; read from each VM on 2026-12-27
(`/proc/cpuinfo`, `nproc`, `/proc/meminfo`, `uname -r`, `findmnt`).
Other lanes' runs shared every VM but atomos-build23's.

## Method

Three runs on build VMs, each its test alone (run
[as a QEMU test is run](README.md#running-a-records-commands)), its
machines' processes read every ten seconds over SSH as they ran (`ps -o
pid,rss,etimes,args` of the person's processes, `qemu-system` and
`swtpm`), and the host's `MemAvailable` and `AnonHugePages`:

- M1, atomos-build8, 2026-12-26 18:18 to 19:08 UTC:
  `atomos_test::atomos_test_answers_every_claim_an_image_carries_and_fails_on_an_untrue_one`
  -- a router with the plane, given its floor of 16384 MiB (Q-513), and
  its prober of 1536 MiB, booted three times; passed, 3032 s.
- M3b, atomos-build11, 2026-12-26 19:07 to 19:35 UTC:
  `desktop_session::a_desktop_machine_boots_into_its_person_s_session_where_every_app_draws`
  -- a desktop machine of 3072 MiB with a VGA adapter (`-device VGA`,
  `-display none`), booted twice; passed, 1765 s.
- M3c, atomos-build12, 2026-12-26 19:40 to 19:41 UTC:
  `desktop_session::on_a_gpu_that_keeps_its_buffer_the_handover_shows_no_black_picture_at_all`
  -- a desktop machine of 3072 MiB with `virtio-vga`; failed after 138 s
  on its own assertion of the compositor's start (`acceptance/desktop.rs`,
  "served at 6.512321s, started at 23.87s"), which reads two clocks and
  is no part of this question: the machine ran 40 s.

The build23 figures are QA's host recorder's (`MemAvailable`,
`AnonHugePages`, every five seconds; times UTC), from the run stopped at
17:38, and the tests are named from the run's kept captures: the
machines of `-m 16384` are those of the twelve tests whose router carries
the plane -- `the_flagship_bound_by_atomos_test_holds_every_claim`,
`pools::a_router_on_a_pool_keeps_its_leases_and_its_threat_zones_through_a_reboot`,
`applied::an_application_is_asked_as_its_people_ask_it_and_broken`,
`a_router_keeps_the_version_before_where_its_threat_feed_fails`,
`a_router_refuses_what_its_threat_feed_lists`,
`answered::the_names_a_router_answers_of_its_neighbour_fail_from_its_network_while_broken`,
`atomos_test::atomos_test_answers_every_claim_an_image_carries_and_fails_on_an_untrue_one`,
`protection::every_built_topology_of_the_protection_matrix_holds_every_claim_its_image_carries`,
`stepped::a_machine_that_does_not_settle_after_a_step_fails_it_naming_the_claim_that_did_not_hold_again`,
`vault_opened::a_virtual_machine_opens_its_vault_from_its_hypervisor`,
`stepped::a_test_s_steps_are_taken_in_a_world_of_its_own_each_act_settled_and_its_last_check_broken`
and `atomos_test_boots_a_project_s_machines_beside_each_other`.

Where a scope lies was read from `/proc/<pid>/cgroup` of a process the
stage started in it: on atomos-build12 with the former `delegated_scope`,
and on atomos-build16 with the scope created with `Slice=`.

### The command lines

Each test alone, from the root of the block's tree on the build VM (M1
shown; M3b and M3c name their tests instead):

```text
cargo test --locked -p atomos-cli --features qemu --test qemu -- atomos_test::atomos_test_answers_every_claim_an_image_carries_and_fails_on_an_untrue_one --exact
```

The sampler beside it, over SSH on the VM the run named ("running on
..."), every ten seconds until the run ended (M1 and M3b read
`MemAvailable` and `AnonHugePages` as well):

```text
ps -u "$(id -u)" -o pid=,rss=,etimes=,args= | grep -E "[q]emu-system|[s]wtpm"
```

The whole effect stage, M4, its run in a scope bounded to 75 % of the VM's
memory (M5 the same without the bound):

```text
systemd-run --user --scope -p MemoryMax=75% nice -n 19 timeout 12000 cargo xtask ci effect
```

and its recorder every ten seconds: `/proc/meminfo`'s `MemTotal`,
`MemAvailable` and `AnonHugePages`; `user.slice`'s `memory.max` and
`memory.current`; and the count, summed resident memory and `-m` of every
QEMU of the account (`ps -u "$(id -u)" -o rss=,args=`).

### The raw numbers

Every sample and each run's whole log were kept, 8.9 MiB together. The
samples lie beside this record in
[0436-what-qemu-holds-beside-a-guest/](0436-what-qemu-holds-beside-a-guest/)
(`m1/ps.log.zst`, `m1/rss.txt`, `m3b/ps.log.zst`, `m3c/ps.log`,
`m4/rec.log.zst`, `m5/rec.log.zst`, `m5/reds.txt`, and the VM of M3c, M4
and M5 in its `host.txt`). The runs' logs are not in the repository, for
they name the account that drove the runs: `m1/run.log` (16,481 bytes,
SHA-256 `cfce5eecb7842333e08b54b7e2e1d742d79042f0f946904175fe225612b6a791`),
`m3b/run.log` (6,525 bytes, SHA-256
`e13f26d00e420b5aa1bdf2517377e12c4e67d03c0262913246d203872a2a2ee9`),
`m3c/run.log.zst` (8,813 bytes, SHA-256
`1ac686ae6a18df14b7676201577b3735147fa1ff871acc66660d7dd406b8ba45`),
`m4/run.log.zst` (132,972 bytes, SHA-256
`09763374b4bc4a251ff0f2d42905cab0070f85a050a5e9e2b3ba151c3a51466c`),
`m5/run.log.zst` (205,413 bytes, SHA-256
`2995eac3ae0975f3164e3a7b1fa4c31c8db19489bfbba9aa78bf3361cf9c474f`) and
`m5/run-refused.log` (858 bytes, SHA-256
`cd212aa191de90f70c2e872f821abb01037252ec939b235306fe4e840c9aa89c`). The
build23 recorder is QA's (`/var/tmp/hostrec-20261226/` on atomos-build23).

## Results

### A guest's memory over its life (M1)

| Machine | `-m` (MiB) | Resident at most (MiB) | Own (MiB) | Resident 16 GiB after |
|---|---|---|---|---|
| image, first boot | 16384 | 16423 | 39 | 10 s |
| prober, first boot | 1536 | 1573 | 37 | -- |
| image, breaking boot | 16384 | 16426 | 42 | 38 s and more |
| prober | 1536 | 1574 | 38 | -- |
| image, third boot | 16384 | 16424 | 40 | 10 s |
| prober | 1536 | 1574 | 38 | -- |

The breaking boot grew more slowly -- 247, 5583, 7702 and 10391 MiB at 4,
16, 27 and 38 s -- and reached the whole all the same. Each TPM emulator
held 7 to 8 MiB. Once resident, no guest gave memory back while it ran:
nothing in the image reports free pages to the host (roadmap M11.21).

### A guest with a screen (M3b, M3c)

| Machine | Adapter | `-m` (MiB) | Resident at most (MiB) | Own (MiB) |
|---|---|---|---|---|
| desktop, first boot (1298 s) | VGA | 3072 | 3150 | 78 |
| desktop, second boot (323 s) | VGA | 3072 | 3121 | 49 |
| desktop (40 s) | virtio-vga | 3072 | 3125 | 53 |

The desktop's own was 48 to 50 MiB for its first fourteen minutes and
rose to 68 and at the most 78 MiB as its session drew; its TPM's emulator
held 7 MiB. With `-display none` QEMU shows no screen of its own; what it
holds beside a machine with no adapter is the adapter's memory -- 16 MiB
of VGA memory by QEMU's default -- and what it keeps of what the guest
draws. The most, 78 + 7 = 85 MiB, is 21 MiB above the 64 reserved for a
machine with no screen: 32 MiB more for an adapter.

### atomos-build23 (QA's recorder, 2026-12-26 UTC)

| Time | MemAvailable (GiB) | AnonHugePages (GiB) |
|---|---|---|
| 17:32:37 | 245 | 0 |
| 17:33:13 | 223 | 11 |
| 17:34:26 | 206 | 29 |
| 17:35:01 | 154 | 80 |
| 17:35:35 | 95 | 140 |
| 17:36:08 | 55 | 183 |
| 17:37:12 | 10 | 228 |
| 17:37:24 | 4.6 | 233 |

The effect run was stopped at 17:38 after 895 s, 41 QEMU processes left
running. Train N admitted its acceptance tests in `ci/legacy.sh` by each
test's measured peak, 10240 MiB where the host had no history -- and
atomos-build23 had none -- against `MemAvailable` less 4096 MiB read as
the stage started, at most 21 at once (a third of the host's 64
threads). A plane test's machines need 16384 + 1536 MiB and their QEMUs'
own: twelve of them 211 GiB; with the other tests' machines beside them
more than the host had.

### Where the stage's scope lay

With the former `delegated_scope`, created by `StartTransientUnit`
without a slice, a process of the scope on atomos-build12 was in
`/user.slice/user-1036.slice/user@1036.service/app.slice/run-....scope`:
the person's `app.slice`, which no run's bound reaches. Created with
`Slice=` naming the innermost slice of the stage's own process, on
atomos-build16 it was in `atomos-guestsfit-run-....slice`, whose
`memory.max` was 256735723520 -- the run's bound, 95 % of the host as the
build VMs' tools set it then.

### The effect stage on a 251 GiB VM (M4)

**M4 and M5 ran without the machines' reservation.** The stage lays its
tests in a scope of their own on a build VM, and `cargo xtask
control-groups exec` started each test there without the variables the
run set for it (`control_groups::born`, mended 2026-12-27 by foldtraind,
beneath this block): no test read the broker (`ATOMOS_MEMORY_BROKER`,
`ATOMOS_MEMORY_ACCOUNT`), so no machine reserved anything, none waited and
none was refused, and the tests were admitted by their estimates alone --
their history, 10 GiB where none -- within the room. The room the runner
said, the recorder's figures and the kill the runner named are what they
say; what they do not show is the reservation's effect. QA's M6 (a quiet
host) ran without it too.

The whole stage on atomos-build21 (251.7 GiB, 64 threads), its run bounded
at 75 % (`VM_RUN_MEMORY_MAX`), the host read every ten seconds: the room
said 188.6 GiB; at the most 43 QEMUs at once, 11 of them of 16 GiB,
holding 180 GiB; MemAvailable at the least 21.2 GiB, 8.4 % of the VM, in 2
of 343 readings, as other accounts' runs held about 40 GiB outside the
run's bound. A run's own bound does not hold what every run on a VM holds
together.

### The effect stage beside a bound on `user.slice` (M5, without the reservation)

The whole stage on atomos-build15, its run at the default bound, with
`user.slice` bounded at 90 % (226.5 GiB) by the coordinator on 2026-12-26,
another lane's whole coverage stage beside it for half an hour: the room
said 202.8 GiB, read from `user.slice`; at the most 41 QEMUs at once, 11 of
them of 16 GiB, holding 204.7 GiB. **MemAvailable fell to 13.1 GiB, 5.2 %
of the VM** (21:48 UTC), below a tenth in 15 of 593 readings.
`user.slice`'s `memory.events` counted its bound reached 4,679,672 times
and one process killed for want of memory (a 16 GiB machine; the runner
named it in its test's failure); its `memory.stat` counted 207 million
pages of files read back after they were taken (`workingset_refault_file`)
and its `memory.pressure` 262 s in which all of it stalled. The stage
ended with 38 reds, 27 beyond the base's run on a quiet VM, every one of
them a claim bound by time or the one killed. The room had counted the page
cache as free and filled the parent until the working file cache thrashed;
and of the 25.2 GiB outside the parent's bound, about half was not free
either. No fixed bound on the parent keeps a tenth: the coordinator ruled
on 2026-12-27 that none is set on the landing hosts, and that block
05-admissionowners admits a new guest only while `user.slice`'s memory
pressure lies under a stated bound, reserving the file cache a guest needs
and builds and test programs too.

## Threats to validity

The figures are of one test of each kind, on hosts other lanes shared;
the resident memory of a guest is the kernel's, not the load's, and the
own of a QEMU is the same order on each host. A guest whose image did not
wipe its memory at boot would hold less at first, and its memory the
more as it ran: the reservation does not depend on when it is touched.

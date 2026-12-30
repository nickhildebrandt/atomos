# 0463 -- broken attack asks before and after the daemon's watch

**Date:** 2026-12-27
**Question:** How long does each attack's claim take while broken, and while
whole, before and after the test daemon ends a claim at its first sight of
the attacker outside its bound's reach (roadmap M4.247)?
**Answer:** **On the desk, the fork bomb's broken ask fell from 18.5 s
to 1.3 s and the thread bomb's from 21.1 s to 0.9 s, the memory
attackers' by 0.7 s each, which already failed within two seconds; 38.8 s
a breaking run in all. Every whole ask held, in the same time as before.
Once each beside it: 26.1 s won in the manual's breaking run, 76.2 s in
the pool's and 69.8 s in the answered router's, each within the bound the
brief set it -- 69, 77 and 73 s, the desk's 69.**
Before, the thread bomb's judge waited until its attacker had stood still
for twenty seconds, and the fork bomb's as long, or until the kernel's
out-of-memory killer acted in the base; the watch sees the bombs' units
outside the workload's slice, or the workload past its `TasksMax=`, about
a second into the attack. Placed in the base, a memory attacker starves
the desk's base of memory so soon that the kernel's out-of-memory killer
acts there within two seconds, which the claim's judge already read as its
failure. The files' attacker, the flood and the pool's fill are not
watched, and take what they took: the pool's fill 18.4 s broken before and
16.4 s after, once each.

---

## Input and hardware

- **Test:** `a_desk_trusts_the_instance_s_root_until_its_member_and_link_are_set_aside`
  (`atomos-cli`'s QEMU tests), which asks every attack's claim of the desk
  in its attack round, and breaks, asks and mends each in its breaking run:
  a desk of 1 GiB booted beside a router.
- **Before:** develop at `b39b29f31df`. **After:** the same commit with
  roadmap M4.247's change as block brokenasksend had it staged then, named
  by the gate's fingerprint of the tree: the first run the tree
  `2f4cd2e666b7`, the second and third `8fea3c39df0e`, which differs from
  it by five fixes of stage 1's lints alone. Neither has the block's later
  changes -- its tests' timeouts by category, two helpers that inject a
  refusal into tests, the watch of an unwatched attack counting nothing up
  front instead of returning early, the engine's test of a store, and the
  review's fixes: the failure of a command whose `timeout` ran out says so
  first, and a child of the script that refuses its `TERM` is said beside
  the script ended. None of them changes when a broken ask ends or how a
  held one is judged.
- **Hardware:** the Azure build VM `atomos-build12`: AMD EPYC 9V45, 64
  processors, Debian 13, Linux 6.12; loaded by other lanes' work, 2 to 6
  per processor at each run's start and end as the tool said it, on both
  sides alike.
- **Runs:** three of each side, alternating: after, before, after, before,
  after, before. The test passed in all six: 617 to 682 seconds after, 636 to 730 before.
- **Beside it, once a side, 2026-12-28:** `every_page_of_the_manual_with_steps_for_stage_3_is_followed_as_written`,
  `pools::a_router_on_a_pool_keeps_its_leases_and_its_threat_zones_through_a_reboot`
  -- the one test that breaks the pool's fill -- and
  `answered::the_names_a_router_answers_of_its_neighbour_fail_from_its_network_while_broken`,
  in that order of their names, one cargo run each side. Before:
  `b39b29f31df`; after: the same commit with the block's change as staged
  in its review's fix round, its index the tree `09250fb094cd`, the code
  as the block ends. Both sides at once, on `atomos-build3` (the same
  model, idle at the start, 0.3 to 0.4 per processor, 0.2 and 0.8 at the
  end); all three tests passed on each, 3,582 s together before and 3,348
  s after.

## The method

Each run's consoles, kept in its record, are read by their kernel
timestamps:

- **whole:** the `took=` of each claim's `TESTD ok` line in the attack
  round, two starts a run;
- **broken:** from the first start of the claim's sentinel
  (`atomos-layers-sentinel.service`, the first unit every attack's script
  starts) after the daemon's line before it, to the next `Reload requested`
  -- the mend's `daemon-reload` -- once a run.

The figure is the broken ask's own: the breaking before it and the mended
ask after it are the same on both sides. The console cuts the daemon's
line of a broken claim at 8 KiB, before its `took=`, so the line cannot
say it.

## The raw numbers

Mean, and least to most, of three runs a side, in seconds:

| Claim | Broken, before | Broken, after | Won | Whole, before | Whole, after | Watched for |
|---|---:|---:|---:|---:|---:|---|
| `exhaustion:fork_bomb` | 18.5 (9.7-24.3) | 1.3 (0.9-1.6) | 17.2 | 2.4 (2.4-2.5) | 2.2 (2.0-2.5) | slice |
| `exhaustion:thread_bomb` | 21.1 (20.8-21.4) | 0.9 (0.8-1.0) | 20.2 | 1.7 (1.7-1.7) | 1.7 (1.6-1.7) | tasks |
| `exhaustion:memory_bomb` | 1.8 (1.7-1.8) | 1.1 (0.8-1.5) | 0.7 | 2.3 (2.2-2.4) | 2.2 (2.2-2.3) | slice |
| `exhaustion:memory_files` | 1.9 (1.7-2.1) | 1.2 (0.7-1.5) | 0.7 | 2.5 (2.3-2.6) | 2.6 (2.5-2.7) | slice |
| `exhaustion:file_descriptors` | 8.3 (8.0-8.9) | 8.0 (8.0-8.1) | 0.3 | 8.7 (8.6-8.8) | 8.5 (8.3-8.8) | none |
| `exhaustion:log_flood` | 3.6 (3.5-3.7) | 3.7 (3.6-3.8) | -0.1 | 3.7 (3.6-3.8) | 3.8 (3.7-3.8) | none |
| `layers:lower_layers_serve` | 1.9 (1.4-2.7) | 1.4 (1.4-1.5) | 0.4 | 1.9 (1.8-2.0) | 1.7 (1.6-1.9) | none |

The unwatched claims' differences are the runs' spread. The four watched
claims won 38.8 seconds a breaking run of the desk; the test took 640.7
seconds a run after (617 to 682) against 679.7 before (636 to 730), 39
seconds less.

What each broken claim failed by, after: the slice proof, "the attacker
ran outside the workload's slice, beneath none of its bounds:
base.slice/base-agent.slice/atomos-attack-1.service holding ...", for the
fork bomb, the memory bomb and the memory files; "the workload held
3,215 to 3,615 tasks, more than the 741 its configuration bounds it to" for
the thread bomb -- in every run.

Before, the fork bomb's judge failed once its attacker had stood still
for twenty seconds ("the workload's slice never met a bound ...: the
attacker stood still 20 seconds"), or when the kernel's out-of-memory
killer had acted in the base, which the judge read 8 and 22 seconds into
the attack ("the kernel killed processes out of memory outside the
workload while a fork bomb ran above it, before the workload met its
bound, by group: base.slice 1" and "... 5"). The thread bomb's said "the
workload's bound of tasks never refused a thread ...: the attacker stood
still 20 seconds" in all three. The memory bomb's and the memory files'
judges failed within two seconds, on the kernel's kills out of memory in
the base.

**The fork bomb's proof comes before the base is first asked to start
a process.** The judge asks the base to start one every five seconds,
the first five seconds into the attack; the slice proof ended the broken
ask within 1.6 s, and before, no start was refused for as long
as the attack ran.

**Three more tests, once a side** (the broken asks, in seconds; the
watched claims' sum is what a breaking run won):

| Claim | Manual, before | Manual, after | Pool, before | Pool, after | Answered, before | Answered, after | Watched for |
|---|---:|---:|---:|---:|---:|---:|---|
| `exhaustion:fork_bomb` | 7.1 | 0.9 | 32.2 | 1.5 | 33.5 | 1.1 | slice |
| `exhaustion:thread_bomb` | 20.4 | 0.6 | 36.9 | 2.3 | 31.1 | 2.7 | tasks |
| `exhaustion:memory_bomb` | 0.9 | 0.8 | 3.5 | 0.7 | 3.2 | 0.8 | slice |
| `exhaustion:memory_files` | 1.1 | 1.1 | 9.0 | 0.9 | 7.4 | 0.8 | slice |
| `exhaustion:file_descriptors` | 4.5 | 4.5 | 8.1 | 5.1 | 6.7 | 6.8 | none |
| `exhaustion:log_flood` | 2.9 | 2.9 | 3.9 | 3.4 | 3.4 | 4.0 | none |
| `exhaustion:disk_fill` | -- | -- | 18.4 | 16.4 | -- | -- | none |
| `layers:lower_layers_serve` | 0.7 | 0.7 | 1.4 | 1.4 | 1.0 | 1.0 | none |
| **Watched, won** | | **26.1** | | **76.2** | | **69.8** | |

The pool's fill is not watched: its breaker takes the journal's room, and
its attacker meets the pool's own `ENOSPC`, so that no attacker outside a
bound's reach is there to be seen. Its broken ask took 18.4 and 16.4
seconds, the runs' spread, as the files' attacker's 8.1 and 5.1 did. Its
whole asks took 9.0 and 9.2 seconds. One run a side is no spread of its
own; the desk's three are.

**Against the brief's bounds.** The brief bounded what the broken asks of
five claims -- the two memory attackers, the thread bomb, the files'
attacker and the pool's fill -- could give back at most, less what each
takes when it holds, in each of four tests' breaking runs: the desk's
69 s, the manual's 69, the pool's 77 and the answered router's 73. What came back,
of those five (the three watched; the files' attacker and the pool's fill
gave nothing) and with the fork bomb, which the brief let take the same
proof once it came before the base's first refused start:

| Test | Bound | Won by the five | Won by the fork bomb | Won in all |
|---|---:|---:|---:|---:|
| desk | 69 | 21.6 | 17.2 | 38.8 |
| manual | 69 | 19.9 | 6.2 | 26.1 |
| pool | 77 | 45.5 | 30.7 | 76.2 |
| answered | 73 | 37.4 | 32.4 | 69.8 |

Each is within its bound. The manual's and the desk's memory attackers
already failed within two seconds, the base's out-of-memory kill being
their judges' proof, so that their part of the bound was never there to
win on a machine that small.

**A router, once, after, the day before:** `answered::the_names_a_router_answers_of_its_neighbour_fail_from_its_network_while_broken`
on `atomos-build19`, with the change, a router of 16 GiB: broken asks of
1.8 s for the fork bomb, 0.9 s for the memory bomb, 1.6 s for the memory
files and 4.1 s for the thread bomb, whose workload is bounded to 20,332
tasks; each by the proof above. Its whole asks of the memory attackers
take 13 and 26 seconds, so a broken one that waited for its attacker to
stand still took about as long before.

## The conclusion

The watch ends the two bombs' broken asks about twenty seconds sooner on
every machine -- thirty on the routers -- and the memory attackers'
wherever the base outlasts them for a while. A held claim is judged as
before: the whole asks took the same time, and every claim held in all
twelve runs.

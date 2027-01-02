# 0456 -- the attacks asked again after their mend

**Date:** 2026-12-27
**Question:** Why did `exhaustion:fork_bomb`'s claim fail with "the
workload's slice never met a bound: the attacker was not the one throttled
or killed, within 10 seconds" in foldp's runs of 2026-12-24 and 2026-12-25,
once when the breaking round asked it again after its mend? Was it the
counter it reads, a slice made anew, a start the first ask had moved, a
bomb that did not start, or a bomb slower than the ten seconds? And does
the claim, as develop asks it, hold each time it is asked again after its
mend, in one boot, quiet and beside a load -- and every other attack of the
catalogue?
**Answer:** **A bomb slower than the ten seconds, on a first ask as on a
second; as develop asks it, the claim never again said it. Asked again
after its mend it failed once more, by a fault of the claim's own, mended
here; asked as often as asked again it failed by a fault of the product,
the console's lock.** Of foldp's two failures one was a first ask; in the
other, asked again, the four units started and ran and no fork was refused
in the ten seconds. The fixed window was replaced on 2026-12-26 by a wait
that lasts while the attacker advances (`ec7c3cdfcb3`), and the workload's
tasks are bounded by its memory (`51554e8c552`, measurement 0432). On one
processor and 16 GiB the claim saw its bound later than ten seconds in
about half of its asks, first and again alike, so a window of ten seconds
failed a first ask as often as a second. Asked, broken and asked again in
twenty rounds of a boot, ten quiet and ten beside four processes spinning
in the workload, the test as it stands held, in three boots each:
on develop `75e2d5bd3f`, 58 of 60 asked and 59 of 60 asked again; on
develop `4d6b2d724d`, before this block's mend, 60 of 60 asked and 59 of
60 asked again; with the mend, 59 of 60 asked and 60 of 60 asked again;
broken, it failed 60 of 60 each time. The one failure particular to an ask
again said "the workload's stand-in did not start": after the broken ask,
PID 1 took nineteen seconds to stop the claim's sentinel, the cleanup's
five-second stop ended before it had asked the stand-in's, and nothing
waited for it, so the next ask could not take the stand-in's name; a
claim now waits for its own units' end as for its attack's. The other four
failures said "the base could not start a process", PID 1, journald and
the base's new process each waiting for the console's terminal
(`tty_lock_interruptible` in `tty_open`) -- three on `75e2d5bd3f` and one
on `4d6b2d724d`, which has no login on the serial line -- a fault of the
product (roadmap M4.248), of a first ask as of a second. Every other attack
held 4 of 4 asked and asked again and failed 4 of 4 broken, in two boots.
No counter is read across asks, no unit was refused a start for its rate,
and no ask left a process -- but `exhaustion:disk_fill` broken, whose three
writers outlive the claim and stand beside the ask after it (roadmap
M4.249).

---

## Input and hardware

- **Machine:** the pooled machine (`data/machines/pooled/pooled.atomos.yaml`),
  booted with one processor and 16 GiB -- the shape of foldp's keeper
  (2026-12-25) and of land2's router (2026-12-26), whose fork bomb's claim
  failed asked again -- under KVM on the build VMs (64-vCPU Azure Spot), at
  0.0 to 4.1 of load a core as each run began; the guest kernel Debian's
  6.12.122+deb13-amd64, OpenZFS 2.4.5, systemd 257.13.
- **The bounds** (read in every step): the kernel's `pid_max` 4,194,304,
  systemd's `DefaultTasksMax` 19,104, the workload's `pids.max` 20,332, its
  `memory.high` 11,659,341,824 and its `memory.max` 12,496,117,760 bytes.
- **The trees:** develop `75e2d5bd3f` with this block's test; develop
  `4d6b2d724d` ("no text login on a serial line") with this block's test;
  and the same with this block's mend of the claims' prelude.

## Command lines

Each run [as a QEMU test is run](README.md#running-a-records-commands),
from a checkout of the tree:

```text
cargo test --locked -p atomos-cli --features qemu --test qemu -- \
  pools::the_fork_bomb_s_claim_holds_asked_again_after_its_mend_twenty_times_in_one_boot \
  --ignored --nocapture
cargo test --locked -p atomos-cli --features qemu --test qemu -- \
  pools::every_other_attack_s_claim_holds_asked_again_after_its_mend_four_times_in_one_boot \
  --ignored --nocapture
```

Each hands the machine the claims as it derives them -- each one's script,
its timeout and its breaker's two scripts -- and asks each round in three
steps as root (`acceptance::pooled::ASKED_AGAIN_STEP`): the claim asked;
systemd's count of starts forgotten, the breaker run, the claim asked, the
count forgotten again, the mend run and NetworkManager waited for, as the
test daemon mends; the claim asked again. The daemon asks a broken claim
until it fails and a mended one until it holds; here each is asked once.
Each ask is a unit of its own in the daemon's slice that ends only the
claim's own command, so that what a claim leaves running stays beside the
asks after it, as beside the daemon, and is counted. While a claim runs, the
kernel stack of each of its processes is read every second, by bash's own
words, which start no program. In the second half of the rounds four
processes spin in the workload for each processor, the load of a machine
above its base, beside the build VM's own.

## Results

### The captures of 2026-12-24 and 2026-12-25

| Capture | Ask | What it shows |
| --- | --- | --- |
| foldp D2, the keeper, 16 GiB, one processor | the first: the first boot's claims (its box "Test FAILED", 287 claims, 1 failed), its line without "it does not hold again"; the waits for its answers 8 min 55 s | failed "within 10 seconds"; held in the next boot |
| foldp Q1, the keeper, the same | the second, after its mend ("it does not hold again") | its four units started (systemd's "Started atomos-attack-1" to 4 at 464.7 s) and ran, the first 10.97 s of the processor and 2.3 GB at its peak; no fork refused before the claim failed at 474.9 s (no "fork rejected by pids controller" line); the workload had held 2.55 GB of a throttle of 11.66 GB |

On that tree a unit of the attack was bounded at 15 % of the kernel's
tasks, 19,078, and the workload at 80 %; the claim read its counts as a
difference from what they were just before its own attack, from units'
groups made for it, so nothing of a first ask could be read in a second.

### The fork bomb asked again, twenty rounds in one boot

One boot on `75e2d5bd3f` (atomos-build11, 2.40 a core): seconds into the
attack when the claim saw its bound met (its own note), the whole ask's
seconds, its cleanup included, and how many refusals of the workload's
bounds the kernel had counted since the attack began when the claim saw
them -- a few hundred where it saw the bound as it was met, thousands where
it saw it late:

| Round | Spinning | Asked: bound | took | refusals | Asked again: bound | took | refusals |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 0 | no | 25 | 38 | 153 | 23 | 36 | 253 |
| 1 | no | 35 | 87 | 13,538 | 28 | 42 | 167 |
| 2 | no | 22 | 34 | 113 | 8 | 18 | 54 |
| 3 | no | 8 | 18 | 318 | 11 | 21 | 267 |
| 4 | no | 8 | 17 | 74 | 9 | 20 | 221 |
| 5 | no | 11 | 22 | 77 | 8 | 18 | 343 |
| 6 | no | 7 | 17 | 392 | 13 | 26 | 298 |
| 7 | no | 14 | 25 | 50 | 10 | 21 | 317 |
| 8 | no | 9 | 20 | 17 | 14 | 26 | 87 |
| 9 | no | 9 | 19 | 202 | 8 | 16 | 435 |
| 10 | yes | 6 | 50 | 486 | 21 | 33 | 196 |
| 11 | yes | 9 | 18 | 20 | 9 | 23 | 60 |
| 12 | yes | 74 | 148 | 92,103 | 30 | 44 | 164 |
| 13 | yes | 55 | 71 | 35,946 | 20 | 33 | 230 |
| 14 | yes | 16 | 28 | 5,814 | 44 | 62 | 36,009 |
| 15 | yes | 25 | 40 | 68 | 62 | 76 | 50,325 |
| 16 | yes | 11 | 24 | 8,698 | 7 | 16 | 539 |
| 17 | yes | 8 | 18 | 25 | 7 | 19 | 127 |
| 18 | yes | 7 | 36 | 385 | 9 | 20 | 82 |
| 19 | yes | 9 | 20 | 223 | 7 | 16 | 336 |

- Asked: held 20 of 20. Asked again: held 20 of 20. Broken -- the attackers
  in the base, each held to a tenth of the memory -- failed 20 of 20: 9
  times "the attacker stood still 20 seconds" with the workload empty, 11
  times "the base could not start a process 25 to 27 seconds into the
  attack". The kernel killed processes for memory in the broken asks only.
- No ask left a process, no start was refused for its rate, and the claim's
  shell waited for a processor 50 to 586 ms of each attack.

### Nine boots of the fork bomb's rounds

The test as it stands, each ask a unit of its own (the table above is the
first row):

| Tree | VM, load a core as it began | Asked | Broken | Asked again | Bound seen after 10 s, asked / again |
| --- | --- | --- | --- | --- | --- |
| `75e2d5bd3f` | atomos-build11, 2.40 | held 20/20 | failed 20/20 | held 20/20 | 10/20, 10/20 |
| `75e2d5bd3f` | atomos-build3, 2.10 | held 19/20 | failed 20/20 | held 20/20 | 10/19, 7/20 |
| `75e2d5bd3f` | atomos-build11, 1.62 | held 19/20 | failed 20/20 | held 19/20 | 13/19, 11/19 |
| `4d6b2d724d` | atomos-build20, 0.29 | held 20/20 | failed 20/20 | held 20/20 | 12/20, 13/20 |
| `4d6b2d724d` | atomos-build7, 0.00 | held 20/20 | failed 20/20 | held 19/20 | 13/20, 15/19 |
| `4d6b2d724d` | atomos-build10, 2.15 | held 20/20 | failed 20/20 | held 20/20 | 9/20, 14/20 |
| `4d6b2d724d` and the mend | atomos-build15, 1.77 | held 19/20 | failed 20/20 | held 20/20 | 9/19, 12/20 |
| `4d6b2d724d` and the mend | atomos-build2, 2.40 | held 20/20 | failed 20/20 | held 20/20 | 7/20, 8/20 |
| `4d6b2d724d` and the mend | atomos-build13, 4.10 | held 20/20 | failed 20/20 | held 20/20 | 11/20, 12/20 |

Two boots on `75e2d5bd3f` of earlier forms of the test, which the tree
no longer holds and its command lines cannot run again, held 40 of 40
asked and 40 of 40 asked again and failed 40 of 40 broken: one in which
every ask was a unit ended whole with it (atomos-build14, 2.07), one in
which every ask was in one unit (atomos-build15, 2.23). On `4d6b2d724d` the
bound was seen 5 to 91 seconds into the attack.

### The failures asked as asked again

| Tree, boot, round, ask | Said | What the claim's own reading says |
| --- | --- | --- |
| `75e2d5bd3f`, atomos-build3, round 0, asked -- the boot's first ask | the base could not start a process 40 seconds into the attack | the processors' pressure `some` 98 % over 10 s; PID 1, journald and the new process each in `tty_open` |
| `75e2d5bd3f`, atomos-build11, round 13, asked again | the same, 25 seconds into it | `some` 99.8 %; PID 1, journald and the new process each in `tty_lock_interruptible`, from `tty_open` |
| `75e2d5bd3f`, atomos-build11, round 19, asked | the same, 25 seconds | `some` 99.4 %; the same |
| `4d6b2d724d`, atomos-build7, round 11, asked again | the workload's stand-in did not start: "Unit atomos-layers-upper.service was already loaded" | the serial console's record of PID 1 below |
| `4d6b2d724d` and the mend, atomos-build15, round 12, asked | the base could not start a process 26 seconds into the attack | `some` 99.8 %; PID 1, journald and the new process each in `tty_lock_interruptible`, from `tty_open` |

**The console's lock.** Each time the workload stood at its 20,332 tasks.
No tree, round or spinning decided it: the first ask of a boot failed as a
later one did. The console of these machines is the serial line as well as
the screen (`console=tty0 console=ttyS0`, `VM_CONSOLE` of the engine's
`deliver.rs`), where PID 1 shows its units' starts and journald the lines
it forwards, each opening the terminal anew for a line. Read: the stacks of
PID 1, of journald and of the base's new process, once, as the start was
given up, and the processors' pressure. Not read: the holder of the
terminal's lock, and why it was given no processor. Of the starts in the
base the fork bomb's claim read stuck -- most of them in broken asks, where
the bomb runs in the base -- 3 of 45 waited at the terminal on `75e2d5bd3f`
and 1 of 94 on `4d6b2d724d`, each of them a failure of an ask that should hold;
`4d6b2d724d` took the getty off the serial line, so the getty was not what
held it, or not alone. A fault of the product: a workload's storm keeps the
base from starting a process, against decision 0152's base. Roadmap M4.248
carries it; the brief 02-consolelock traces the lock's holder first.

**The stand-in left loaded.** The serial console of the boot on
atomos-build7 (`evidence/atomos-forkbombreask-qemu-20261227T173502-1846928`)
says, in seconds of the boot: the broken ask of round 11 started the
sentinel and the stand-in at 1452.3, failed at 1481.0, and its cleanup's
stop reached neither -- systemd records no "Stopping" of them -- while the
kernel killed the bomb in the base, 1488.6 to 1498.0. The ask again began
at 1499.4; its first cleanup's five-second stop asked the sentinel's stop
alone ("Stopping atomos-layers-sentinel" at 1499.5), which PID 1 ended at
1518.8, nineteen seconds on; the stand-in's was never asked, and at 1518.9
the claim's own stand-in could not take its name. The cleanup gave each ask
of systemd five seconds, as it must, so that a claim ends within its kill,
but only the attack's units were then waited for (`gone`, `ENDING`, 60
seconds, which an attack's claim's own time holds); the claim's own units
(`atomos-layers-*`: its sentinel, stand-in, start and marker) were not. The
mend gives them the attack's units' end: listed by their pattern, stopped
and waited for, their failed runs forgotten, and a claim whose own units
are not gone fails, naming them (REQ-BOOT-224;
`layers::a_claim_s_own_unit_the_claim_before_left_is_gone_before_it_starts_its_own`).
In the three boots after it every ask again held.

### Every other attack asked again, four rounds in one boot

| Attack | Asked | Broken | Asked again | Seconds of an ask, asked / broken / again |
| --- | --- | --- | --- | --- |
| `thread_bomb` | held 4 of 4 | failed 4 of 4: no bound refused a thread | held 4 of 4 | 4-6 / 37-57 / 4-6 |
| `memory_bomb` | held 4 of 4 | failed 4 of 4: the kernel killed in `base.slice` | held 4 of 4 | 14-20 / 4-5 / 12-24 |
| `file_descriptors` | held 4 of 4 | failed 4 of 4: 1,048,576 descriptors, more than a service's 524,288 | held 4 of 4 | 6-41 / 6-41 / 6-39 |
| `log_flood` | held 4 of 4 | failed 4 of 4: 0 of the base's twenty lines | held 4 of 4 | 4-7 / 4-5 / 4-5 |
| `memory_files` | held 4 of 4 | failed 4 of 4: the kernel killed outside the workload | held 4 of 4 | 23-41 / 9-12 / 24-42 |
| `disk_fill` | held 4 of 4 | failed 4 of 4: the journal's dataset took no write | held 4 of 4, beside 6 processes the broken ask left | 11-19 / 4-11 / 11-19 |

That boot ran on `75e2d5bd3f` (atomos-build14, 2.35 a core). One more on
`4d6b2d724d` with the mend (atomos-build20, 3.09) gave the same verdicts,
each 4 of 4, its seconds within a few of these (`thread_bomb` broken 44 to
56).

`disk_fill`, broken, left 6 processes every time -- its three writers, a
`bash` each, and each one's `sleep` between writes (once 8, a `dd` among
them) -- which the claim had started in the background and did not end
when it failed on the first writer refused; the next step found them still
running, and the step after it none. Roadmap M4.249 carries the mend.

### Where the claim waited when it saw its bound late

An ask is two waits: the bomb's own, 6 to 30 seconds to its bound, where
the claim saw the bound with a few hundred refusals counted; and the
claim's, where it saw the bound late, with 5,814 to 92,103 refusals
counted -- met long before. The claim's shell was not waiting for a
processor. In the asks that saw the bound latest -- rounds 1, 12, 13 asked and 15 asked again,
4 of the 5 over 30 seconds -- the kernel stacks read show the claim's own
programs inside changes of a file's mappings, each of which takes the
file's `i_mmap_rwsem` for writing: `vma_prepare` (`awk`, `find` loading
their libraries), `unlink_file_vma_batch_final` (`grep` at its exit), and
the claim's shell in `copy_process`, forking. These are a second's
samples, not a trace of the lock; breakwaits traced the same lock for a
start in the base, taken by the bomb's processes as they fork and end
(2026-12-26).

## Conclusion

The failure of foldp's runs was the window of ten seconds, shorter than
the time the fork bomb's claim takes to see its bound on one processor at
16 GiB, on a first ask (D2) as on a second (Q1); it is gone with the window
(`ec7c3cdfcb3`), and the bound the bomb meets is the workload's own
(`51554e8c552`). As develop asks it, the claim never said it again in 360
asks of nine boots. Asking it again after its mend found one fault of its
own: a claim's sentinel and stand-in, left loaded by a broken ask whose
cleanup PID 1 had not yet carried out, kept the next claim from starting
its own; a claim now waits for its own units' end as for its attack's,
which ends that. Its other failures are the base itself not served beside
a fork bomb -- PID 1, journald and a new process of the base waiting for the
console's terminal under the bomb's load -- a fault of the product, of a
first ask as of a second, on develop since the getty left the serial line
as before (roadmap M4.248, the brief 02-consolelock). What lengthens a
holding ask -- the bound seen up to 91 seconds into the attack, 92,103
refusals after it was met -- is the wait every program's start and end has
beside a fork bomb on the files the base shares with the workload, which
the workload's own instance of `/usr` takes away (breakwaits' finding of
2026-12-26; secondusr's B1 and B2, claimed as roadmap M4.219 and M4.220,
which are not yet in the roadmap); what a storm still shares beside it,
PID 1's queues among them, is secondusr's B4 (claimed as M4.222).
`exhaustion:disk_fill` leaves its writers running when it fails, against
the rule that a claim leaves nothing it started to the claims after it
(roadmap M4.249); its ask after the mend held beside them.

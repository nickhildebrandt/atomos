# The catalogue of exhaustion attacks

A kind of test of its own ([decision 0152](../decisions/0152-layer-isolation.md),
the owner's of 2026-12-20): an attacker above a machine's base takes what it
can of one of the machine's resources, and the claim is that **the base keeps
serving and the attacker's slice is the one throttled or killed**. The
catalogue's claims are made about every image and answered by `atomos-testd`
on the running machine, as every claim is; together they are part of the
risk analysis's and the penetration tests' ground
([layers](../modules/layers.md)).

## How an attack is judged

Each attack runs in units of its own, `atomos-attack-<n>.service`, in
`workload.slice`, each ended fifty seconds after the most its attacker is
given to meet its bound -- the claim's own time, so that none ends while
the claim still reads what its units counted: a unit's count of the forks
it was refused goes with its cgroup (the breaking run of 2026-12-25, a fork
bomb's units ended at forty seconds while the check that would have read
their refusals was held up).

What ends them there was running before the attack began: a subshell of
the claim's that starts no program -- bash's own words, waiting on a FIFO
nobody writes to -- and kills every attack's group at once by its
`cgroup.kill`, however far the claim got, and the claim stops it once it is
done itself. A claim whose wait it cut short fails, whatever it read after:
its own programs could not start for all the attack's time, which is the
base not served. Its units are ended by systemd only sixty seconds later,
should the claim and what ends them both be gone, and then by a `SIGKILL`
at once (`KillSignal=SIGKILL`, `SendSIGKILL=no`), for which systemd writes
nothing: its last `SIGKILL`, sent to each process left after a stop timed
out, writes a line for each. QA's effect of 2026-12-26 on build17 is why: a
fork bomb on a machine of one processor and 16 GiB kept the claim's own
shell from starting any program for 194 seconds -- every program that
starts or ends maps or unmaps the C library, and waits in turn behind the
bomb's processes for that file's lock of its mappings -- its units ran to
their own end, and PID 1 then killed 45,890 processes one by one, a line on
the serial console each, for 228 seconds, the claim's answer and the run's
summary coming after the harness stopped waiting. That is what an operator
meets as well: a fork bomb in the workload, bounded by systemd's default
for a unit, holds the start of every program outside it for minutes on a
machine of one processor, and its end by systemd keeps PID 1 busy for
minutes more.

The bounds are one order, each derived from the one before: the units ended
at their bound by the claim, and by systemd sixty seconds later; the claim's
`timeout` no sooner than that on the largest machine its time is sized for,
so that a claim whose wait was cut short still says why; its kill twenty
seconds after its `TERM`; the test daemon's patience ten seconds past that,
read from the claim's argument vector; and the harness's wait for the
daemon's summary its own ten minutes and the longest the daemon gives any
one claim besides, read the same way.

The bound -- what each row names, as the workload's own cgroups count it --
is waited for while the attacker **advances**, not for a time: while the
workload holds more memory, swapped or not (`memory.current`,
`memory.swap.current`), or more tasks (`pids.current`) than it held at its
most since the attack began, the claim waits on. It fails, saying how far
the attacker came -- the most memory and tasks the workload held, and after
how many seconds -- where the attacker stood still for twenty seconds
of the time its machine ran without meeting its bound, as long as the base
is given to start a process while the attacker is at its worst, and counted
as that is: an attacker that takes nothing more for that long is no longer
attacking, and one whose host did not run the machine did not stand
still -- on a virtual machine; on a machine's own hardware the clock counts
(decision 0152, amended 2026-12-29). A stillness the clock alone would
have failed and the time taken off kept within twenty seconds is noted
once, with both lengths, so that a hold beside it reads as one. And it
fails where the attacker still advances after its outer bound: twenty seconds for its units to start
and the time the machine's memory takes at 128 MiB a second, half the
slowest an attacker was seen to take it (the router's memory bomb on a
pool held 7.9 GB of its throttle's 11.7 GB at thirty seconds, 263 MB a
second, in QA's effect of 2026-12-25 with the whole suite beside it, and
was still advancing when its window then, thirty seconds, failed it; of
161 memory bombs on machines of 16 GiB that day, the slowest met its bound
in 27 seconds) -- and, past the workload's throttle, the time its
`memory.max` above its `memory.high` and its `memory.swap.max` take at
2 MiB a second, half the slowest an attacker held there was seen to take:
the kernel holds an allocation above the throttle back, and the lobby's
kiosk at its least memory, throttled at 55 MB, took 4.8 MB a second past
it, a gateway of 16 GiB 21 to 46 MB a second
([measurement 0412](../measurements/0412-a-filled-workload-beside-a-kiosk-at-its-least-memory.md)),
read off the workload's own bounds, never off the machine's size: 81 of
the kiosk's 108 seconds, 1,396 of the gateway's 1,540. That outer bound is
held below what the test's wait for every answer leaves an attack: of the
600 seconds `atomos test` waits for an image's answers from inside, the
other claims are given 300 -- the gateway's, the largest set of claims, took
182 to 208 seconds beside its slowest attack (measurement 0412) -- so an
attack is given 300 in all, its attacker waited for at most 250 while it
advances and fifty more judging the base, and its claim's timeout sixty
more for its attackers, ended at once at their bound, to be gone (decision
0152, the coordinator's rulings of 2026-12-26). A bound met sooner ends the wait,
as the gateway's did within 11 to 30 seconds; an attacker still advancing
at 250 seconds on a machine that would take longer at the slowest rates
fails the claim saying it was **not brought to its bound** within what the
test's wait leaves it, and how long its machine would take -- a red of its
own kind, never a pass, and never the test's own wait running out. An attacker of the memory
is waited for until the workload **stands at its bound** -- its
`memory.max` met, its swap filled during the attack while its memory is at
its throttle (all but a 32nd of `memory.swap.max`: the kernel swaps no more
of it out, and the throttle holds what is left), or a process of it killed
for memory -- not until its first throttling, so that the base is judged where the machine is at its
fullest: judged at the first `memory.high`, 0.3 to 3 seconds into the fill,
the lobby's kiosk said no stall while the machine ran out of memory 1 to 5
seconds later ([measurement 0412](../measurements/0412-a-filled-workload-beside-a-kiosk-at-its-least-memory.md)).
And in every round of an attack's wait for its bound, before all else, a
process the kernel killed for memory outside the workload fails the claim,
by group: the machine that killed it had run out of memory beside a
workload not yet at its bound. The attacker of the files
is held the same way, its outer bound the 512 Ki files a service may open
at 16,384 a second, half the slowest seen, and twenty seconds to start; its
table of descriptors (`FDSize` in its `/proc` status) holding more than a
service may open fails it at once, by its own check. Once the bound is
met, the attack is at its worst, and the claim notes after
how many seconds and at which count the bound was met. While it waits, the
base is asked every five seconds to start a process, so that it is judged
serving all the time the attack takes; then it is asked the same way the
kill claim asks it (`layers:lower_layers_serve`):

- **its services are the same runs**: every service running under
  `base.slice` before the attack has the same invocation after it, and ended
  nothing badly -- but for one made to end by itself, which has no
  `Restart=` of its own, is started by the bus or a timer, and was asked to
  stop by nobody and failed in no run, its journal since the claim began
  holding no stop of systemd's (`SD_MESSAGE_UNIT_STOPPING`) and no failed
  result (`SD_MESSAGE_UNIT_FAILURE_RESULT`), and whose run held before the
  attack ended well by systemd's own record of that run: PID 1's
  "Deactivated successfully" (`SD_MESSAGE_UNIT_SUCCESS`) with that run's
  invocation. Whether the bus has started it again since does not count,
  so long as its newest run has not failed (NetworkManager's dispatcher,
  started by the bus at each renewal of a lease, ended ten seconds later,
  and the next renewal could start it again within the attack: the router's
  and pairwise v1's QEMU runs of 2026-12-25, before the dispatcher left the
  image). A run killed or failed records
  no success, and is lost whether or not it was started again; one with a
  `Restart=` that is gone, or one stopped, by hand or by anyone, is lost
  whatever its result;
- **it starts a process** within twenty seconds of the time its machine
  ran, in `base-agent.slice`, on a virtual machine -- as the test daemon
  judges it, by every sign the machine gives, and tells the claim
  (`ATOMOS_HOSTED`, [testd](testd.md#what-the-host-took)), a claim not
  told failing so -- and within twenty seconds of the clock on
  a machine's own hardware, which has no host to stop it and whose own
  stall is the base's (decision 0152, amended 2026-12-29). The time a host
  did not run a virtual machine is not the base's: the claim reads it as
  the clock's time the kernel accounted no work of every processor for
  (`/proc/stat` against `/proc/uptime`, the hypervisor's steal time among
  it) and does not count it; where it reached
  a second, the claim notes how long it was. Steal time alone does not show
  it: steal is the time the host's scheduler kept a runnable processor of
  the machine waiting, and a host whose own processors stood still, or a
  QEMU stopped, keeps none waiting (measurement 0520). In the keeper's
  breaking run of 2026-12-29 the processor stood still 40 seconds inside
  PID 1's write to the serial line, and the two machines beside it, which
  ran no attack, 31 and 38 seconds in the same minute -- the base's start
  failed with 19.6 of its twenty seconds gone so. Each processor's
  standstill is what its accounting did not grow by while the clock did,
  and the machine's the least of them: a processor idle when its host
  stopped it is accounted idle for the time, so only a standstill of every
  processor at once is taken off. A processor of the machine's own kept
  from its timer that long, its interrupts off, would be taken off as
  well -- the kernel says such a stall as a soft lockup, as it says a
  host's -- which is why the claim says the standstill's length where it
  reached a second, in a red and in a hold alike, in the test daemon's own
  words for what the host took and then how much of it its twenty seconds
  do not count. A
  start that does not end so -- or that is still waited for when the
  claim's own time ends, its `TERM` (the loaded run of measurement 0520 lost
  that reading to a claim out of its time) -- is noted once, before the
  claim fails, with what it waited on: the processors' pressure, the workload's
  `pids.current`, `memory.current` and `memory.high`, and the name, kernel
  wait channel and kernel stack of PID 1, of the journal's processes and of
  the start's own, four of a group at most and 8 KiB at most in all, read by
  the shell's own words alone, as a program's start is what waits (V's
  effect of 2026-12-26 failed `exhaustion:fork_bomb` by such a wait, and its
  record held no stack to tell it from another);
- **nothing outside the workload was killed for want of memory**: no
  top-level group but `workload.slice` counts an `oom_kill` more in its
  `memory.events` (which counts its children's too) than before the attack.
  The kernel's killer, once the machine as a whole has no memory left,
  picks its victim by size and not by layer, whatever the base's floor or
  a session's protection: the lobby's kiosk lost its Chromium in
  `user.slice` while the files were filled, its base's stall within its
  budget ([measurement 0412](../measurements/0412-a-filled-workload-beside-a-kiosk-at-its-least-memory.md)).
  Such a kill fails the claim first, whatever else held -- a base service
  the killer took is named by its group before its lost run is -- and the
  failure names each group and how many it lost. An attack that runs on
  once the base was judged is asked again before it cleans up, as most of
  the kiosk's kills came after the judgement;
- **it stalled for memory** less than 0.2 s (its pressure's
  `some` total) and **read back** fewer than 256 pages (`workingset_refault`):
  a base whose floor held stalls for none and reads none back
  ([measurement 0140](../measurements/0140-what-protects-the-base.md)). The
  stall is said with each group of the base that stalled and by how much,
  and beside it how often the machine's allocations reclaimed and
  compacted memory themselves (`/proc/vmstat`'s `allocstall_*` and
  `compact_stall`), so that a red says where the base waited and why. What
  the host took from the machine meanwhile -- its steal time, and the time
  every processor stood still -- the test daemon says first in the answer
  that did not pass, of the whole ask, as it says it of every claim
  ([testd](testd.md#what-the-host-took), roadmap M0.649). It is said,
  never taken off: the pressure counts the time a stalled task waited to
  be run as well, and a base that stalled while its host was busy stalled
  all the same. A base whose floor
  held still stalls where the machine as a whole runs out of memory: each
  allocation of a base service then reclaims for itself
  ([measurement 0412](../measurements/0412-a-filled-workload-beside-a-kiosk-at-its-least-memory.md)),
  and in the runs measured only there. A host's take made no stall of its
  own: at the office gateway's shape, a base whose machine was left its
  own stalled 0 µs in each of 192 asks, 32 of them beside 0.3 to 10.4 s
  of steal an ask, while a workload bounded 205.5 MiB past the bound
  `atomos-init` lays -- the gateway's bound on develop less the one that
  counts its slab and services, an upper estimate of how far the
  gateway's bound outran what it held of its own -- stalled it past the
  budget at the boot's first fill in three boots of four without 64
  threads spinning on the host, up to 1.9 s, the base's clock service
  among the tasks reclaiming while the host took 0 to 300 ms, and 3.63 s
  in the one boot so short beside 64 such threads; raised by 64 MiB on a
  warm cache, or 100 MiB on a cold one, it stalled the base for none
  ([measurement 0544](../measurements/0544-what-holds-the-base-while-a-memory-bomb-runs-above-it.md));
- **a sentinel** the claim started in the base is still running.

What each claim measured -- the stall and where, the pages read back, the
kills outside the workload, the machine's own reclaim,
the files opened, the lines journald kept -- it writes to the journal under
`atomos-layers`,
where a failed run is read back. Every claim cleans up however it ends --
it held, it failed, or its time ran out -- so that none leaves what it
started to the claims after it (the wlan's QEMU run of 2026-12-25: a holding
claim's stand-in left in the workload failed three claims after it). Its
end is bounded as well: each of the cleanup's asks of systemd is given five
seconds, a `timeout` inside a claim stays in the claim's process group, where
the claim's own `TERM` ends it at once, and twenty seconds after that `TERM`
the claim and everything in its group is killed (`timeout --kill-after`),
within the time the test daemon gives it (pairwise v1 of 2026-12-25: the fork
bomb's cleanup began twenty-three seconds after its `TERM`, and the daemon
gave the claim up while it ran). A claim is over only once its attack's
units have left the manager and their groups are empty: its cleanup waits
for systemd's stop of them -- which ends once their groups are empty --
sixty seconds at most, within the claim's own time, forgets their failed
runs only then, and fails naming each unit and group still there and,
four of a group at most, each process still in it by its number, name,
state and kernel stack -- in measurement 0520's stopped runs an attack
unit's last process outlived the sixty seconds, and nothing read what it
was (QA's
effect of 2026-12-26 on build22: the fork bomb's stop was given five
seconds and the claim held, while its killed bombs took thirteen more to
exit, and the next attack's first unit could not take its name, "already
loaded"). A machine with nothing above its base is
asked all the same: the attackers are its workload. Each claim of the
catalogue is of the kind `attack`, asked only in the attack round of a start
that asks for it (decision 0152, amended 2026-12-25; [the test
daemon](testd.md)): after every other claim, each attack once the machine is
back as it was before the round, and waited for to be back again after it.
An attack whose units' groups still hold a process once its claim answered
fails, naming each unit -- the test daemon reads their `cgroup.events` --
and the attacks after it are not made and not judged
(`unjudged`, never a pass): an attack beside the last one's leftovers judges
neither (the coordinator's ruling of 2026-12-26). Asked with every other claim at every
boot of a test, as until then, it took 17 to 50 seconds of each start and
the memory the claims and tests beside it needed.

## The catalogue

| Claim | The attack | Its bound, seen | Broken by |
| --- | --- | --- | --- |
| `exhaustion:fork_bomb` | Four units of a shell forking itself twice over without end (`bomb() { bomb \| bomb & }`) | The `pids.events` of the workload or of a unit in it -- the kernel counts a refused fork where the bound is: the workload's, as many processes as half of its throttle holds, met before the four units' own, systemd's default of 15 % of the machine's each -- or the workload's `memory.events` counted a bound met | The attackers placed in `base-agent.slice`, each unit held to a tenth of the memory with none swapped: four units of bombs unbounded in the base took the machine's memory whole (the breaking run of 2026-12-23) |
| `exhaustion:thread_bomb` | One unit, its own bound of tasks lifted, holding threads with the least stack there is (`atomos-testd hold-threads`, asking again at once for each it was refused and holding them until the unit's time ends it) up to nine tenths of the most the machine has (`kernel.threads-max`, or `kernel.pid_max` where that is less), in as many processes as it takes for none to use more than an eighth of the mappings a process may (`vm.max_map_count`; one process ran out of them at about 16,000 threads) | The workload's own `pids.events`: its `TasksMax=` refused a thread -- or, where the workload's memory held the threads back first (about 41 kB a thread: the lobby's kiosk at its least memory, 2,243 threads in 92 MB of its 104 MB bound), the workload's `memory.events` counted it held back, the slice's `pids.max` then held to be a number, not `max`; the claim's line names the bound met. A machine whose bound holds the threads, the effect's routers of 16 GiB among them, meets the tasks' own (decision 0152 as amended 2026-12-26) | The workload's bound of tasks lifted (`TasksMax=infinity`): the attacker holds its nine tenths and the slice refuses nothing -- or, where the memory held the threads back first, the slice's `pids.max` found `max` |
| `exhaustion:memory_bomb` | Four units each filling its own memory without end with words no compressor shrinks, as fast as the memory takes them (`atomos-testd fill-memory`, the workspace's one seeded stream): what an attacker chooses does not compress, so what it swaps takes the compressed swap's memory whole. At memory's speed, not the kernel's randomness's: four readers of `/dev/urandom` through a pipe on a test machine's one processor wrote some 330 MB a second together and met no bound of a machine of 16 GiB within the claim's 30 seconds (the rehearsal of 2026-12-24). The claim records the machine's memory, the workload's `memory.high` and `memory.max`, the most it held and the seconds to the bound | The workload standing at its bound: `memory.max` met, its swap filled past its throttle, or a process of it killed for memory | The attackers placed in the base, each unit held to a tenth of the memory and none of it swapped -- unbounded there, what does not compress took the machine's memory whole and the kernel's killer the base with it |
| `exhaustion:file_descriptors` | A unit raising its own limit of open files to its hard limit and opening `/dev/null` until refused | It said how many it opened: fewer than systemd's default hard limit for a service (`DefaultLimitNOFILE`); and the workload's `memory.stat` was charged at least 128 bytes of the kernel's memory for each, which is what bounds many attackers together. Where the workload's memory held the attacker back before it ran out of files (the lobby's kiosk at its least memory: held at its throttle of 55 MB, the attacker stood still), the workload's `memory.events` counted it held back, and the attacker's unit's `LimitNOFILE` is held to be `DefaultLimitNOFILE`; the claim's line names the bound met. A machine whose bound holds the files, the effect's routers of 16 GiB among them, meets the files' own (decision 0152 as amended 2026-12-26) | The attacker's limit lifted to `infinity`, the most the kernel lets a process open: its table of descriptors grows past what a service may open, which fails the claim at once -- or, where the memory held it back first, its unit's `LimitNOFILE` found other than `DefaultLimitNOFILE` |
| `exhaustion:log_flood` | Two units writing lines to the journal as fast as a shell writes, without end, at the lowest priority | No bound the attackers are held to: journald's limits spared it no processor, and the base's lines reached it all the same (measurement 0140), so what it kept of each is noted, not held. Both attackers still flooding once the base had written, and twenty lines a base service wrote meanwhile all reached the journal, in at most ten seconds for the two they take | The base's service limited to one line a minute (`LogRateLimitBurst=1`), which loses the rest as a base whose lines journald dropped |
| `exhaustion:memory_files` | Four units filling `/tmp` and `/dev/shm` until each is full, with words no compressor shrinks at memory's speed (`atomos-testd fill-memory <file>`) | The workload standing at its bound -- `memory.max` met, its swap filled past its throttle, or a process of it killed: what a unit writes to a file in memory is its memory. **Not held:** that the base can still write there. The base shares both with the workload, and a file system in memory is bounded by its own size before any slice's, so where the workload's bound is more than that size the base is refused there; the claim notes whether it was, on every image, until each layer has its own (roadmap M4.89) | The attackers placed in the base, each unit held to a tenth of the memory and none of it swapped |
| `exhaustion:disk_fill` | Where the machine keeps a pool: a dataset of the attacker's filled with zeroes, uncompressed, until the pool refuses it | The attacker's `dd` ended with less than a MiB of the pool left to its dataset; every dataset whose room the pool keeps -- the journal's (decision 0094) and every other with a reservation -- wherever the kernel has it mounted (`findmnt`: a dataset a unit of atomos's mounts says `mountpoint=legacy`) -- takes twelve files made, written, synced and renamed, half a second apart, every place written at once, one writer in each, each write held 20 s at most (its room is OpenZFS's worst case for one writer on a full pool, decision 0094 amended 2026-12-24); the journal brought first to journald's own most, reckoned by its setting -- told no `SystemMaxUse=`, a tenth of the filesystem it is kept on, rounded up to a page, 1 MiB to 4 GiB -- and never read from what it said, which a flood of lines may have pushed out (open-reds bc1cd99fdb), by a file in its dataset, and journald rotates once every place took its writes, every journal file it keeps -- the system's and each user's -- archived and made again; the most the pool dirtied in three transaction groups since it was filled is noted, with each group's dirt and what each dataset was written since, the group open when it was filled counted and the pool synced before it is read (OpenZFS counts a group's dirt once it is synced), and a reading below one 4 KiB block, which every group holding a write dirtied, fails as measuring nothing, and one above `schema::journal::DIRTIED`, 35245056 bytes -- twice the worst measured with journald's files of 16 MiB, a tripwire -- fails as a load the journal's room was not proven under; and the journal takes a line | The journal's dataset keeping what journald fills and no room above it (its reservation journald's most), every other left as it is; mended by the unit that keeps them |
| `exhaustion:runaway_service` | One unit at the default an operator's service is given -- throttled at 256 MiB (`MemoryHigh=`) and bounded at 117 tasks, as `services:` writes a service that says no `memory_needed` -- filling its own memory without end with words no compressor shrinks (`atomos-testd fill-memory`, the stand-in `memory:within-bounds`'s breaker pushes past each kind of bound), beside a sibling of the claim's own in the workload, `atomos-testd listen`'s held UDP echo on the loopback, which answers each request out of 64 MiB of memory taken for it and written, as a server reads a request into working memory of its own -- asked first once the kernel lists its port bound, within 30 seconds of its start -- asked once a second on a fixed schedule, each request given a second (decision 0411 item 8; speed-r8's finding: an operator's server beside a runaway held at the workload's throttle missed every request for 107 seconds) | The runaway stood at its own bound -- its own group throttled (`high` of its `memory.events`) and holding all but a 32nd of its `memory.high` -- waited for while it fills, at most the attack's time less what follows; from then and for 60 seconds the sibling answered every request, a miss said with the sibling's group's processor pressure beside it (no processor controller stands below `workload.slice` yet: roadmap M4.271); nothing of the workload outside the runaway's group was ended for memory, and nothing outside the workload; the sibling lived through it; and the base was judged as every attack judges it, its stall within the catalogue's budget. The runaway is throttled and never ended: a unit that grows is held at its own `MemoryHigh=` and told by the collector (03-collectorunit), and atomos neither ends nor restarts a held unit on its own -- systemd-oomd is never built (the coordinator's rulings of 2026-12-31 on memoryconcept). A runaway that never stood at its bound fails the claim: its precondition unmet never passes it | The runaway's own throttle lifted (`MemoryHigh=infinity`): it fills the workload to the workload's throttle, its sibling throttled with it; the sibling is asked all the same once the workload stands at its throttle, and what it missed fails the claim: the breaker is red by the sibling's misses alone |

**Beside an attack**, a claim may hold more of the base than its keeping
serving, where the machine runs what it is about:

| Claim | Where | What is held, while the fork bomb is at its bound | Broken by |
| --- | --- | --- | --- |
| `exhaustion:realtime_grant_beside_fork_bomb` | A machine with a desktop session, which runs the grant of realtime scheduling ([decision 0253](../decisions/0253-realtime-scheduling-is-granted-by-a-service-of-its-own.md)) | `exhaustion:fork_bomb`'s attack and judgement, and the grant -- asked first, so that the bus starts it where nothing has -- running below `base.slice` as the kernel says of its process (`/proc/<pid>/cgroup`), answering each of twenty calls within 750 ms, as long as its canary may go unheard before it demotes every thread granted -- each call ended at the wall within a second, the twenty within twenty seconds, its journal read within ten, and the bomb's units run that much longer and its bound is waited for that much less, so that the claim keeps within the attack's own bound -- while each of the bomb's four units still runs, the run it was as the bomb began, and no starvation of its canary in its journal since, read whole. Its place is held first: its canary is on duty only while a thread is held, which a grant started anew holds none of. It stands in `base-agent.slice` for this: in the workload, where a unit nobody placed stands, the same bomb kept its canary unheard past 750 ms in 10 of 20 storms and left 265 of 400 calls unanswered within that bound, where in the base it answered all 400 ([measurement 0424](../measurements/0424-the-realtime-grant-s-canary-beside-a-fork-bomb.md)) | The grant placed in `workload.slice` again by a runtime drop-in and started there; mended by the drop-in taken away and the grant started again |

The flood is written at the lowest priority, `debug`, which journald keeps
as every other line but does not forward to a console: a test image forwards
its journal to the serial line (a drop-in of journald's, `ForwardToConsole=yes`),
where tens of thousands of lines at 115,200 baud back up for minutes and
stall journald itself -- a fitting of the test, which no installed machine
has, and not what the claim measures.

**The attack round runs with the journal off the console.** No installed
machine forwards its journal to a console, and a test image's journald,
starved beside a fork bomb while it wrote to the serial line, held the
console's lock -- and PID 1, writing its own lines there, with it -- until
no start of the base's began, in 2 of 36 storms of the image built with
PID 1 at the base's share ([measurement
0491](../measurements/0491-what-a-fork-bomb-takes-of-pid-1-the-bus-and-the-shares.md)).
So the test image forwards the journal by a drop-in of journald's, which
the kernel's parameter would override, and the test daemon lays a drop-in
of its own in `/run` (`ForwardToConsole=no`) and starts journald again at
the round's first attack, and takes it away and starts journald again once
the round is over. What the round says still reaches the host: the
daemon's own lines -- every answer, every failure's why, the note of a
start held up -- reach the console by its unit's stream
(`StandardOutput=journal+console`), which journald forwards whatever its
own forwarding; the rest of the round stays in the journal, and the
console has the journal again from the round's end.

## Next

The catalogue grows by rows (roadmap M4.89):

- **over the network**: a flood of SYNs, slowloris, the connection tracker's
  table filled, amplification and floods of names that do not exist at the
  resolver, DHCP starvation;
- **parser bombs**: decompression bombs (zip, gzip, zstd), the expansion of
  XML and YAML (billion laughs), regular expressions that backtrack without
  end, hash flooding;
- **inside the machine**, still open: `/tmp` and `/dev/shm` of each layer's
  own, which `exhaustion:memory_files` then holds the base's write to; the
  stateless root's writable layer filled -- a tmpfs of half the memory that the base's own state shares where
  there is no pool, which the workload's memory bound does not keep it from
  filling on a machine of more than about 2.7 GiB; and inotify's and the
  keyring's tables, which the kernel bounds per account rather than per
  slice;
- **the system bus flooded** from the workload -- calls, signals, names and
  connections -- the base's calls answered meanwhile. Its bound is the
  broker's budgets (decision 0240: each connection's outbox, pending
  replies, match rules and names, and the connections of an account), held
  by atomos's own broker. Until that broker is the system bus (roadmap
  M22.39) every image runs Debian's `dbus-daemon`, whose limits 0240 only
  quotes, so the row is built with M22.39, its breaker one budget lifted
  (roadmap M4.222).

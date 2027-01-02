# 0204 -- A warm build of the office: what ran again, and the collection once a command

**Date:** 2026-12-22
**Question:** The bench's first baseline (measurement 0191, lane
benchgate, not on develop when this was written) found a warm build of
`examples/office` running 19 of its 54 steps every time, all of them the
file server's, with and without `--locked`, while the laptop's and the
lobby's builds took every step from the cache. Which input to a step key of
that machine is not stable between two builds of unchanged input -- or, if
none is, what else runs those steps again?
**Answer:** **No step key moves.** Built again in one cache -- in place,
with `--locked`, and from a copy of the cache at another path -- the
office's build takes all 54 steps from the cache, and every key of the plan
is the same in every build. The 19 steps run again because **`atomos build`
of a project collected the cache after each machine**: where the file
server's root is dead -- its record taken away, or written anew by a build
into another cache, as the bench's scenarios did to one copy of the
project -- and its entries were last used more than the hour ago
(`GRACE`), the collection at the end of the gateway's build takes every
entry only the file server reaches, and its build then runs 19 of its 21
steps (the other two the gateway's too). Collected once a command ends,
the same condition runs none. No determinism defect was
found: the cause is the cache's collection, fixed where it is made
(decision 0091 as amended, roadmap M15.88).

---

## Input and hardware

- **The code:** develop `73472ece6` for rounds 1 to 3; the same with this
  block's change (`cache::Collecting`) for round 6. Round 4 timed the
  examples' first and second builds for their acceptance test, and round 5
  was a first try of the fix that measured nothing: its new atomos made
  every key new, as an engine module's epoch moves with any crate beneath
  it, so its "warm" build was a cold one. Round 6 filled its cache and
  built from it with one atomos. A release build
  of every program, as the effect stage builds them (`cargo build --release
  --workspace --bins`, then `release_manual` and `release_desktop` of
  `ci/release-flags.sh`). Round 1's atomos carried one temporary debug line
  in `atomos_engine::plan` that logged each step's epoch, canonical form and
  read inputs beside its key, taken out again before any other round.
- **The project:** `examples/office` of that tree, copied (`cp -a`), with
  keys of its own for `gw01` and `files` made as `atomos init` makes them
  (RSA-2048 db key and its self-signed certificate, RSA-2048 PCR policy
  key).
- **The machine:** atomos-build2, a Standard_D64ads_v7 (AMD EPYC 9V45, 64
  vCPU, 251 GiB), Debian 13, Linux 6.12.122+deb13-cloud-amd64, the work on
  its local NVMe RAID 0 (XFS), shared with other lanes' runs. Debian's
  archive as it was on 2026-12-22, 16:20 to 18:10 CET; the lock list the
  first build wrote held every later build to one state.

## Method

Each round a script run on the build machine, from a checkout of the
commit, in the lane's own unit; every build `atomos build -v --yes --cache
<cache>` in the copy's directory (the project, both machines in one
command), its summary's `Steps` and `Cache` rows and its "Why steps ran"
read back, and the plan's keys compared line by line (`planned <n>:
<module> -- <summary>, <key>`).

1. **Round 1:** a cold build into an empty cache; two warm builds into it;
   one with `--locked`; one into a copy of the cache at another path
   (`cp -a --reflink=auto`).
2. **Round 2:** the bench's condition. Two copies of round 1's cache. A
   build into a third copy writes the project's records anew, so the roots
   of both copies are dead. One copy's files are aged two hours
   (`touch -h -d '-2 hours'`, every file), the other's are left as they are.
   Each then built.
3. **Round 3, the control:** a copy whose roots live -- a build into it
   first, which writes the records its roots are of -- then every file
   but the roots' aged, and built.
4. **Round 6, the fix:** with `cache::Collecting`, a cache filled by that
   atomos, its roots killed as in round 2 and its files aged, built.

## The raw numbers

Steps run of the gateway's 33 and the file server's 21 (two of them the
gateway's too), and the collection's row of the gateway's build:

| Round | Build | gw01 run | files run | The gateway's collection |
|---|---|---:|---:|---|
| 1 | cold | 33 | 19 | (all built) |
| 1 | warm, twice | 0 | 0 | nothing freed |
| 1 | `--locked` | 0 | 0 | nothing freed |
| 1 | a copy of the cache elsewhere | 0 | 0 | nothing freed |
| 2 | dead roots, aged | 0 | **19** | 430.7 MiB freed: 392 entries nothing uses |
| 2 | dead roots, used within the hour | 0 | 0 | nothing freed |
| 3 | live roots, aged | 0 | 0 | nothing freed |
| 6 | dead roots, aged, collected once a command | 0 | **0** | collected once the last machine this command builds is built |

- **Round 1:** cold 209.9 s, the warm builds 5.1 s, 6.8 s, 6.5 s
  (`--locked`) and 5.1 s (the copy). The plan's 54 keys, and each step's
  epoch, canonical form and inputs, were the same line for line in all five
  builds.
- **Round 2's 19 steps** said "the same step, its result let go from the
  cache" for the first of them and "a step that installs packages ran
  before it" for the 18 after it: the keys were the record's of the build
  before, and the results gone.
- **Round 6:** the gateway's route had no "Collect the cache" step; the
  file server's, the command's last, collected: "nothing freed; 1.9 GiB
  kept; the roots of 2 records that are gone taken away".

## Conclusion

- A step key of the office is stable between two builds of unchanged input,
  in one cache, under `--locked` and in a cache moved elsewhere. The bench's
  19 steps were not a key defect, and its warm office figure measured the
  collection, not the keys.
- The collection after each machine of a command was the defect: what only a
  later machine of the command reaches is what that machine asks for next,
  and the hour of grace (decision 0091) covered it only where the cache had
  been used within the hour. It hit every case where a project's records are
  not the ones its cache's roots were made for: a fresh checkout with a kept
  cache, as a CI's job builds -- every machine but the first ran again more
  than an hour after the last job -- and the bench's copies.
- A command now collects once it ends, whatever became of its builds
  (`cache::Commanding`), and where a cap is set makes room once more as its
  first build begins. Round 6 measured the fix's first form, which collected
  after the command's last machine: for a build that succeeds the same
  moment. The office's warm build from the bench's condition runs none of
  its 54 steps. The acceptance test of every example built again from a
  fresh checkout (roadmap M15.90) holds it: 352 s on atomos-build8 for all
  four examples, three builds each, in the release tier; the fresh
  checkout's build runs since under a cap.
- The review of this change asked two more things, decided by the
  coordinator (decision 0091, amended 2026-12-22, point 2): a cache that
  keeps its project but not its checkout, as a CI's, lost the file server's
  steps to the cap's room-making before the first machine after a pause
  longer than the hour; and another command's collection on the same cache,
  between two of this command's machines, could take what a later machine
  reaches. Both are closed by one lease the command takes as its first build
  opens the cache, before any collection, naming its project: every root of
  that project, alive or dead, wherever its checkout was, is kept until the
  command ends. The project is named by its name, for a fresh checkout's
  records sit at another path. A lease over the planned keys of every
  machine was weighed and not taken: a plan's keys are only final once its
  downloads are pinned in the build, and planning every machine first would
  cost a warm build of the office its whole planning time a second time.

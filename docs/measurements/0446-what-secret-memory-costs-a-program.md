# 0446 -- What secret memory costs a program

**Date:** 2026-12-27
**Question:** The secretmemory block keeps every secret atomos-secret's
types hold in `memfd_secret(2)` memory, whose pages the kernel takes out of
its own direct map of all memory. The coordinator asked (2026-12-26) what
that costs a program at its start -- figures before and after on a
program that opens the vault -- and, as taking a page out of the direct
map splits the large pages that map it, what it does to the direct map.
**Answer:** **About 50 µs a region, a few regions a program, no change a
whole run can see; the direct map split for good, one large page a
region at most.** Laying a region of one page and giving it back took a
median of 49.2 µs and 51.8 µs on the two runs (rounds of 100, least 43.6,
most 65.2). A process that opens a vault in the CLI's vault tests made 3.4
regions on average (502 in 148 processes; 2 to 6 each, 1 in three), so
about 0.17 ms at its start. The whole vault test target -- 148 such
processes and their key derivations -- ran in 24.5 s before (median of
five) and 22.6 s after; paired round by round the tree with secret memory
was 1.2 s faster on average, inside the rounds' own drift (both sides fell
from 27 s to 19 s as the VM warmed), so no cost shows at a program's scale.
The direct map is another matter: holding 512 regions moved 248 MiB of
memory mapped by 2 MiB pages into 4 KiB pages on one run (124 large pages
split) and on the other split three 1 GiB pages into 2 MiB ones and 230
2 MiB pages into 4 KiB ones; neither came back once the regions were
gone. Each region newly laid in an unsplit 2 MiB page splits it, once, for
as long as the machine runs.

---

## Input and hardware

- **Hardware:** both runs pinned to `atomos-build14`; the first was
  stopped by the harness's bound on a background command before its vault
  rounds ended, and its region and direct-map figures stand -- a 64-vCPU
  Spot VM with an AMD EPYC 9V45 and `MemTotal` 263,914,176 kB, on Debian
  13's `6.12.122+deb13-cloud-amd64` (printed by the run), `ulimit -l`
  8192.
- **Before:** the lane's base, `HEAD` of the worktree (`b43efe986d`, the
  folds2 pin), taken by `git archive HEAD` into a scratch tree under the
  slot and built there. **After:** the lane's staged tree as it was synced
  to the VM at 01:15 on 2026-12-27 -- secret memory in atomos-secret, and
  every varlink message still in it, which the tree since keeps for secret
  calls alone; the Secret Service's store not yet sealed per secret. Both
  release builds (`cargo test --release --locked`).
- **The program that opens the vault:** the CLI's `vault` test target,
  which runs the `atomos` program 148 times against project vaults --
  making administrators, setting, listing and checking entries -- each a
  process that derives its key from a passphrase and opens a vault.
- **The region:** `what_a_region_costs_measured`, an ignored test of
  atomos-syscall-process's `memory` (run with `--ignored`): a one-page
  region laid and dropped 100 times a round, 20 rounds, after one warm-up;
  then `/proc/meminfo`'s `DirectMap4k`, `DirectMap2M` and `DirectMap1G`
  read before 512 regions are laid, while they are held, and after they
  are gone.

## Command lines

The run, in the block's tree on the VM (`bash -c ...`; `$S` a scratch
directory under `/srv/work/slots/<user>/`, removed by its exact name at
the end):

```
git archive HEAD | tar -x -C "$S/src"
(cd "$S/src" && CARGO_TARGET_DIR="$S/target" cargo test --release --locked -p atomos-cli --test vault --no-run)
cargo test --release --locked -p atomos-cli --test vault --no-run
cargo test --release --locked -p atomos-syscall-process --lib -- --ignored --nocapture what_a_region_costs_measured
# five rounds, before then after in each, timed by date +%s%N:
(cd "$dir" && CARGO_TARGET_DIR="$t" cargo test --release --locked -p atomos-cli --test vault)
strace -f -qq -e trace=memfd_secret -o "$S/strace.txt" cargo test --release --locked -p atomos-cli --test vault
```

The run's whole output (5133 bytes, SHA-256
`deb7b5e505c45a6849031bcf415d2ea0be159f9dab145755802e337a0b367ae9`) is not
in the repository.

## Raw readings

The region, second run (the first: least 43,556, median 49,176, most
65,194 ns):

```
a region laid and given back, ns: least 47448, median 51768, most 59045 (20 rounds of 100)
```

The direct map, KiB mapped by 4 KiB, 2 MiB and 1 GiB pages:

| Run | Before | Holding 512 regions | After they went |
|---|---|---|---|
| first | 5,985,368 / 220,502,016 / 44,040,192 | 6,456,408 / 223,176,704 / 40,894,464 | 6,456,408 / 223,176,704 / 40,894,464 |
| second | 8,291,416 / 229,730,304 / 32,505,856 | 8,545,368 / 229,476,352 / 32,505,856 | 8,545,368 / 229,476,352 / 32,505,856 |

The vault test target, ms, before and after in each round:

| Round | Before | After |
|---|---|---|
| 1 | 26,948 | 27,367 |
| 2 | 26,277 | 23,538 |
| 3 | 24,538 | 22,635 |
| 4 | 20,314 | 18,569 |
| 5 | 18,894 | 18,681 |

Every round of both passed. `memfd_secret` under `strace`: 502 calls in 148
processes; processes by their number of calls -- 3 made one, 58 two, 36
three, 10 four, 11 five, 30 six.

## Reading

A region is a `memfd_secret` call, its length, a reservation and the
mapping over it, its page made by the kernel's own write -- which is where
the kernel takes the page out of its direct map and flushes the TLB for it
-- and, given back, two unmaps and the page put back into the direct map:
about 50 µs on this hardware, the same on both runs. A program pays it a
few times at its start: one shared region for its short secrets, and one
for each secret longer than a kilobyte, a buffer that grows past one among
them -- 0.1 to 0.3 ms a process, far under the key derivation each of
these processes runs, and under the drift between rounds, which fell by 8
s on both sides alike as the VM's caches warmed.

The direct map does not heal. A page of secret memory taken out of a range
mapped by a 2 MiB page splits it into 512 entries of 4 KiB, and one in a
range mapped by 1 GiB first splits that into 2 MiB pages; given back, the
page is mapped again in 4 KiB, and Linux 6.12 joins no split range again.
The 512 regions split 124 2 MiB pages on one run and 230 on the other --
fewer than 512, as the kernel handed out pages that lay in ranges split
already -- and on the other also three 1 GiB pages, as some of its pages
lay in ranges no smaller page mapped yet. A
program's few regions split at most a few large pages at its start, and
the machine's whole life splits at most as many as the distinct 2 MiB
ranges its secret pages ever lie in: the cost is the kernel's own accesses
to those ranges, which miss the TLB more often, never the program's.

## Conclusion

Secret memory costs a program about 0.2 ms at its start, which no whole
run measured here could see, and a few large pages of the kernel's direct
map split for as long as the machine runs. One page per secret would split
one large page per secret; the shared region keeps it to one per program
and one per long secret. The block keeps the regions shared and the
Secret Service's secrets sealed, opened into secret memory one at a time,
so that a store of any size splits no more of the direct map than a few
secrets do.

## The review's round: a read secret's room, and a region cut again

The block's independent review (2026-12-27) found two costs the readings
above did not reach: `whole`, which reads a secret file -- a Network
Manager profile, a key -- gave its buffer room for the most it would read
(64 KiB and one byte, which grew to 128 KiB) however short the input; and
a shared region, once full, was replaced by a new one even where no
secret cut of it still lived. The coordinator asked for the regions laid
and the time for 256 profiles, before and after the two fixes.

- **Input:** `profiles_held_measured` and `profiles_let_go_measured`,
  ignored tests of atomos-secret: 256 profiles of 300 bytes, each read by
  `whole` under the Network Manager's bound of 64 KiB, every one held, or
  each let go before the next is read; said: how many were read before a
  refusal, if one came, and the microseconds they took.
- **Hardware:** `atomos-build10`, as the run's placement chose it -- 64
  vCPUs, `6.12.122+deb13-cloud-amd64`, `ulimit -l` 8192 (printed by the
  run).
- **After:** the lane's tree as synced at 09:45 on 2026-12-27. **Before:**
  the same tree with the two fixes taken out by a patch, applied in the
  run and taken back after it -- `whole` reading in rooms of the most it
  reads, and a full region never cut again.

```
cargo test --locked --release -q -p atomos-secret --lib -- --ignored --exact tests::profiles_held_measured --nocapture
cargo test --locked --release -q -p atomos-secret --lib -- --ignored --exact tests::profiles_let_go_measured --nocapture
strace -f -c -e trace=memfd_secret cargo test ... (each of the two once more)
```

Five rounds of each; the run's whole output (111111 bytes, SHA-256
`5241076595c3d69e3248c43fbda2dd9499beb01e1bc0f1b3e10cf9d84751d595`) is not
in the repository.

| 256 profiles | Before: regions laid | Before: time | After: regions laid | After: time (median of five) |
|---|---|---|---|---|
| every one held | 129, then the program ended: the memory-lock limit left no room for 131,072 more bytes | -- | 64 | 3.9 ms (3.5 to 5.5) |
| each let go | 513 | 377 ms (364 to 443) | 1 | 0.12 ms (0.10 to 0.15) |

Before, a profile of 300 bytes cost a region of 128 KiB -- two calls each
-- so a program holding its profiles was ended by its 8 MiB limit at about
the sixty-fifth, and one letting each go laid and gave back 512 regions,
1.5 ms a profile. After, a buffer starts with a quarter of a region and
grows by doubling, so four profiles share a page; and a long-lived
program's short-lived secrets are cut again and again from the one
region it holds. Each region not laid is also a large page of the
direct map not split (above).

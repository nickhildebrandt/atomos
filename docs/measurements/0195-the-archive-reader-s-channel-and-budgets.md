# 0195 -- The archive reader's channel and budgets

**Date:** 2026-12-22
**Question:** Which channel carries an archive's decoded data from the
confined archive reader to the engine (roadmap M12.26: "the data path
chosen by measurement and recorded"), and does the engine, reading every
archive through `atomos-archive-reader`, keep its budgets -- an archive's
first entry within 10 ms at the 95th percentile, listing and extraction
at nine tenths of the speed of the same work in its own process
(decision 0114 as amended 2026-12-20)?
**Answer:** **`SOCK_SEQPACKET` messages of 64 KiB, the answers of a
reader gathered into as few messages as hold them.** They carry
11.4 GB/s, as a stream socket does, twice a pipe's and two and a half
times 16 KiB messages'. Over them the first entry comes in one to two and
a half milliseconds at the median and within 7.1 ms at the 95th
percentile. In the build the gate runs, listing keeps 107 % and 113 % of
the in-process speed and extraction 103 % to 160 %. In the release build
on a loaded machine extraction keeps it; listing, a few milliseconds in
all, scatters too widely to say: see [The release build's
listing](#the-release-builds-listing). **The gate counts processor time**
(§5d rule 45; [The budgets in processor
time](#the-budgets-in-processor-time)): the first entry 2.3 ms at the
95th percentile, listing 133 % and 144 % of the speed. **Extraction sits
close to the floor** ([The share over paired
runs](#the-share-over-paired-runs)): over twenty paired runs its median
was 100 % to 107 % before the engine read its data in place and 102 % to
109 % after, but for one median of 92 %, the Zstandard archive on tmpfs
on a machine at load 51 -- in the build for tests and in the build
measured for coverage alike, on a disk and on tmpfs. A single run
scatters from 53 % to 161 %, so the gate takes the median of fifteen
paired runs. What both processes spend together is 77 % to 95 % of the
engine's alone.

---

## Input and hardware

- **atomos-build5**: an Azure Spot VM, AMD EPYC 9V45, 64 vCPUs, 251 GiB,
  local NVMe RAID; Debian 13, Linux 6.12.122+deb13-cloud-amd64; Python
  3.13.5; Rust 1.100.
- The machine is shared with other lanes' builds and tests. During the
  budget runs its load average was 31 to 78. So each timing is the
  fastest of several runs, and the two sides of a comparison run by turns.
- The code: the tree of block `archivereader` on `develop` 73472ece6.

## The channel

**The question:** the reader hands the engine each entry's decoded data.
Which kind of channel, and which message size, carries it fastest from
one process to another?

**The program,** run with `python3 -I` on atomos-build5: a child writes
1 GiB in pieces of the size given, the parent reads it into one buffer,
five runs each.

```python
import os, socket, time, fcntl, statistics, sys
TOTAL = 1 << 30
def run(kind, size, repeats=5):
    rates = []
    for _ in range(repeats):
        if kind == 'pipe':
            r, w = os.pipe()
            fcntl.fcntl(w, 1031, 1 << 20)  # F_SETPIPE_SZ
            reader = lambda m: os.readv(r, [m]); writer = lambda b: os.write(w, b)
            close_w = lambda: os.close(w); close_r = lambda: os.close(r)
        else:
            t = socket.SOCK_SEQPACKET if kind == 'seqpacket' else socket.SOCK_STREAM
            a, b = socket.socketpair(socket.AF_UNIX, t)
            reader = b.recv_into; writer = a.send
            close_w = a.close; close_r = b.close
        buf = b'x' * size
        pid = os.fork()
        if pid == 0:
            close_r()
            sent = 0
            while sent < TOTAL:
                sent += writer(buf)
            close_w(); os._exit(0)
        close_w()
        got = 0; start = time.perf_counter()
        into = memoryview(bytearray(size))
        while True:
            d = reader(into)
            if not d: break
            got += d
        took = time.perf_counter() - start
        os.waitpid(pid, 0); close_r()
        rates.append(got / took / 1e9)
    return rates
print(os.uname().nodename, os.cpu_count(), 'cpus; GB/s over 5 runs of 1 GiB each')
for kind, size in [('seqpacket', 16384), ('seqpacket', 65535), ('stream', 65536),
                   ('stream', 262144), ('pipe', 65536), ('pipe', 262144)]:
    rates = run(kind, size)
    print(f'{kind:10s} {size:7d}  median {statistics.median(rates):5.2f}  runs '
          + ' '.join(f'{r:.2f}' for r in rates))
```

**The runs**, GB/s:

Two runs. The first, at a lower load, kept each kind's median and its
range; the second, at a load average of 183, keeps every run. Both read
1 GiB per run into one buffer.

| Kind | Piece | First run: median (range) | Second run: median | Second run: the five runs |
|---|---:|---:|---:|---|
| `SOCK_SEQPACKET` | 16 KiB | 4.50 (4.24-4.59) | 2.47 | 2.40 2.50 2.37 2.47 2.60 |
| `SOCK_SEQPACKET` | 64 KiB - 1 | 11.42 (11.00-11.64) | 5.53 | 6.08 4.97 5.53 5.82 5.29 |
| `SOCK_STREAM` | 64 KiB | 11.59 | 4.87 | 6.15 4.79 4.76 4.87 6.03 |
| `SOCK_STREAM` | 256 KiB | 13.15 | 6.97 | 7.75 6.09 5.71 10.04 6.97 |
| pipe, 1 MiB buffer | 64 KiB | 5.34 | 3.14 | 2.65 3.12 3.14 3.69 3.31 |
| pipe, 1 MiB buffer | 256 KiB | 5.26 | 4.35 | 4.46 4.08 4.35 4.41 4.05 |

At the higher load every channel carried about half as much. Their order
held: 64 KiB messages as fast as a 64 KiB stream, faster than either
pipe, and more than twice as fast as 16 KiB messages.

A first version of the program read each piece into a new buffer, as
`recv` does: the stream socket then read 2.80 GB/s and the pipe 4.85, the
cost of the allocation rather than the channel's. The table reads into one
buffer, as the engine does.

**What follows:** a `SOCK_SEQPACKET` message of 64 KiB carries as much as
a stream socket's 64 KiB piece -- within the runs' spread -- and keeps the
boundaries a stream does not, so that no length read from a reader a
hostile archive took over is trusted to find the next message. A pipe
carries half as much. 16 KiB messages cost four times the calls and carry
two fifths. The protocol's messages are therefore at most 64 KiB, and a
piece of data is read by the reader straight into the message that carries
it.

## Answers gathered into messages

The first build of the protocol wrote each answer as a message of its
own. Listing 3 072 files then took one message, one `poll` and one
`recv` per member, and kept 60 % of the in-process speed in a build for
tests. Two changes brought it to the share measured below:

- **the engine takes a message that waits at once**, with
  `MSG_DONTWAIT`, and polls only when none waits: one call per message
  rather than two;
- **a reader's message holds as many answers as fit**, back to back,
  each ending where its fields do; the reader writes the message once the
  next answer would not fit, at each answer of progress, and before it
  waits for the next request. A listing of 3 072 files crosses in about a
  dozen messages, and an extraction of small files carries several files'
  beginnings, data and ends in one.

The engine also checks each member as it comes, rather than all of them
once the listing is whole, so that its checks run beside the reader's
work.

## The budgets

**The test:** `crates/atomos-archive-reader/tests/budgets.rs`, run by
`vm-qemu.sh` on atomos-build5:

```sh
vm-qemu.sh <worktree> -- -p atomos-archive-reader --test budgets -- --nocapture
vm-qemu.sh <worktree> -- --release -p atomos-archive-reader --test budgets -- --nocapture
```

- **The first entry:** an archive of one file opened 40 times through the
  reader -- a reader spawned, confined, its archive identified and listed,
  the listing checked -- its 95th percentile held to 10 ms.
- **Listing and extraction:** 3 072 files of 16 KiB in 12 folders,
  written as a plain tar archive and as a Zstandard one, and the first six
  folders, half the files, as each again. Each side's time for the half
  is taken from its time for the whole: what grows with the archive. The
  engine's own process reads as it did before the reader -- atomos's tar
  reader over the decoder, each name checked as an entry path, an entry
  made of each member and their listing; for extraction the same
  `Destination` writes, each file staged and published in a batch. The
  reader's side is `reading::open`, and `extraction::extract` of the
  archive opened. The tables below: seven runs each, the two sides by
  turns, the fastest kept. A stage 2 run measured for coverage, whose
  whole and half had been timed one after the other, read 87 % for
  extracting the plain archive (whole 505 / 511 ms, half 319 / 296 ms),
  the half in the engine's process slower than through the reader -- the
  machine's load between the two, not the reader. The test has since
  counted in paired runs, the whole and the half archive one after the
  other in each ([The share over paired
  runs](#the-share-over-paired-runs)).

**What a reader costs once an archive** -- its process spawned, confined,
killed and waited for -- is about a millisecond (the first entry's
median). Its decoder's buffers are touched for the first time in a
process of its own, a cost the engine's process paid once and kept: for
the Zstandard archive the reader's time for half the files was 3.9 ms
above the engine's in one run of the release build. Taking the half
from the whole leaves both out of the share; the first entry's budget
bounds them.

**The runs** (times the fastest of seven; the share the engine's time for
the second half of the files over the reader's):

The build for tests, as the gate runs it (`vm-qemu.sh`, atomos-build12,
the tests one at a time):

| Archive | Work | In process: whole / half | Through the reader: whole / half | Share |
|---|---|---:|---:|---:|
| tar | listing | 62.1 / 23.8 ms | 64.1 / 28.3 ms | 107 % |
| tar.zst | listing | 35.6 / 16.2 ms | 37.9 / 20.8 ms | 113 % |
| tar | extraction | 507 / 173 ms | 362 / 153 ms | 160 % |
| tar.zst | extraction | 466 / 183 ms | 448 / 173 ms | 103 % |

The first entry: 2.44 ms at the median, 7.08 ms at the 95th percentile.

The release build (atomos-build3, at a load average above 30):

| Archive | Work | In process: whole / half | Through the reader: whole / half | Share |
|---|---|---:|---:|---:|
| tar | listing | 13.0 / 5.9 ms | 15.2 / 7.3 ms | 89 % |
| tar.zst | listing | 4.4 / 2.1 ms | 6.0 / 4.4 ms | 143 % |
| tar | extraction | 393 / 274 ms | 390 / 311 ms | 150 % |
| tar.zst | extraction | 603 / 305 ms | 658 / 333 ms | 92 % |

The first entry: 1.33 ms at the median, 5.81 ms at the 95th percentile.

Earlier runs of the release build, before the tests of this file held
each other off -- they had run side by side -- read 94 % and 99 % for
listing the plain archive and 59 % and 79 % for the Zstandard one. A run
on atomos-build3 that another lane's mistaken kill of every `cargo`
process ended at the same time is left out.

## The release build's listing

In the release build a listing of 3 072 files takes the engine 4 to 13
ms, and the reader 1.5 to 3 ms more. The share compares the differences
of two such times on a machine other lanes load: between runs it read
59 % to 143 % for the Zstandard archive. At this size the share says
more about the machine than about the reader. Two findings stand:

- **The reader's fixed cost is the larger part.** The reader's time for
  half the files was 1.4 to 2.4 ms above the engine's; for the whole, 1.7
  to 2.2 ms. What grows with the archive is a fraction of a microsecond a
  member.
- **A profile shows no cost of the channel's own.** A profile of the
  reader's listing (`perf record -e cpu-clock:u`, a release build with
  line tables) spends half the reader's time in the tar reader's own
  parsing and skipping, as the engine's process does, and a few per cent
  in the channel.

The build for tests, which the gate runs, keeps the share with room.
Measured again on a machine of its own, the release build's share would
be known rather than scattered; no such machine was free (atomos-build4 is
the release lane's).

## The budgets in processor time

A gate shares its machine, and a budget in a gate is counted in what the
code controls (§5d rule 45). The wall-clock runs above are the
measurement; `tests/budgets.rs` counts processor time:

- **What is counted.** The test process's own processor time
  (`ClockId::ProcessCpuTime` of itself) and that of each reader it runs,
  which the test reads as the reader's parent -- the reader's filter
  keeps it from asking. A reader's clock is read once it sleeps, waiting
  for its parent's next request: a running process's clock, read by
  another, holds its time only to its last tick.
- **Speed and cost.** Through the reader two processes work at once: the
  reader decodes the next message as the engine checks and writes the
  last. The slower of the two sets the speed; its processor time is
  compared with the engine's alone for the same work. Both together are
  what the boundary costs, said beside it.
- **The breakers.** A reader that decodes 64 MiB before its first entry
  is counted beyond the first entry's budget, the reader's own time the
  most of it; a listing and an extraction done twice through the reader
  are counted beyond the share.

**The run** (the build for tests, atomos-build, 0.57 load per processor,
the least of five counts; times for all the files, then half of them):

| Archive | Work | In process | Engine through the reader | Reader | Speed | Cost |
|---|---|---:|---:|---:|---:|---:|
| tar | listing | 68.2 / 31.5 ms | 23.3 / 10.0 ms | 55.3 / 27.7 ms | 133 % | 90 % |
| tar.zst | listing | 53.0 / 25.5 ms | 21.0 / 9.3 ms | 43.4 / 24.3 ms | 144 % | 89 % |
| tar | extraction | 391 / 159 ms | 350 / 143 ms | 75.3 / 35.1 ms | 112 % | 94 % |
| tar.zst | extraction | 255 / 121 ms | 254 / 107 ms | 42.3 / 19.4 ms | 91 % | 79 % |

The first entry: 1.44 ms at the median, 2.25 ms at the 95th percentile,
of which the reader's 1.22 and 1.92 ms.

- **Listing** is the reader's work: it parses, the engine checks what it
  is sent. The reader's share is the slower; it runs at 133 % to 144 % of
  the engine's speed alone.
- **Extraction** is the engine's work: it writes every file. Its share
  through the reader is the slower; 91 % for the Zstandard archive is
  close to the budget. A file system's work is counted to the process
  that asks for it, and moves from run to run (the plain archive's
  in-process time for the same writes, 232 ms, against the Zstandard
  one's 134 ms). This run took the least of five counts of each process
  and archive; the gate now takes the median of paired runs ([The share
  over paired runs](#the-share-over-paired-runs)).
- **The cost.** Before this run an entry's data was copied four times on
  its way beyond what the engine's own process copies; two of those are
  gone -- the reader reads each piece straight into the message it sends,
  and the engine writes from the message it received
  (`std::io::BufRead`) -- which took the Zstandard extraction's cost from
  82 % to 93 % in the run before this one. Then two remained: the
  kernel's, into the socket and out of it, and the engine's, of each piece
  out of the message into an answer of its own. The engine's is gone too
  since ([The share over paired runs](#the-share-over-paired-runs)); the
  kernel's is the boundary's own.

The first runs of the change found a fault the wall-clock tests had not
reached: an answer of progress that fell due while a piece of data was
read into the message wrote into the same message, the reader panicked,
and its filter ended it at the panic's write. An answer of progress due
then is now written at once in a message of its own, the message being
made left as it is -- not after the piece, since a decoder may read long
for one piece, past the engine's deadline
(`data_that_decodes_much_from_little_says_its_progress_and_every_byte_once`).

## The share over paired runs

A stage 2 run measured for coverage on a loaded machine read 88 % for
extracting the Zstandard archive, below the floor, where the gate then
took the least of nine counts of each process and subtracted. Two
questions followed (the coordinator's note of 2026-12-22, 17:56): is a
build measured for coverage a fair place to judge a ratio against
libzstd, which it does not instrument; and does the share hold once the
engine stops copying each piece of data out of the message it received?

**The test:** `the_extraction_share_over_paired_runs` in
`tests/budgets.rs` (ignored, a measurement). Each of twenty runs is a
paired comparison: the engine's process alone and through the reader,
one after the other, on the whole archive and then on the half, so that
what loads the machine during a run loads both sides of it. It extracts
into the folder `ATOMOS_MEASURED_INTO` names. Run on atomos-build8 (64
processors, its load average 14 to 77 from other lanes' work) by
`vm-run.sh`, in the build for tests and in the one measured for coverage
-- `cargo llvm-cov show-env` with continuous counters, as the coverage
stage builds it -- extracting onto the VM's local disk (XFS) and onto
tmpfs (`/dev/shm`), two rounds of all four, once before the change and
once after it:

```sh
cargo test -p atomos-archive-reader --test budgets -- --ignored --nocapture --exact the_extraction_share_over_paired_runs
```

**The change between them:** an answer of the protocol borrows its data
from the message it was read from (`protocol::Answer<'a>`,
`Answer::read_at`), the engine reads a message's answers one at a time
where it received them, and an entry's data is written from there
(`reading::EntryData`): one copy of each byte fewer in the engine.

**The runs** (each the median of twenty paired runs, with its quartiles;
the load average at the start of each):

| Round | Build | Into | Archive | Before: load, speed (quartiles) | Cost | After: load, speed (quartiles) | Cost |
|---|---|---|---|---|---:|---|---:|
| 1 | plain | disk | tar | 18: 104 % (103-105) | 90 % | 50: 108 % (99-113) | 91 % |
| 1 | plain | disk | tar.zst | 18: 101 % (99-104) | 92 % | 50: 108 % (97-115) | 95 % |
| 1 | coverage | disk | tar | 14: 107 % (104-110) | 91 % | 77: 108 % (101-111) | 90 % |
| 1 | coverage | disk | tar.zst | 14: 102 % (91-110) | 88 % | 77: 106 % (96-109) | 93 % |
| 1 | plain | tmpfs | tar | 38: 105 % (100-107) | 82 % | 51: 107 % (104-108) | 88 % |
| 1 | plain | tmpfs | tar.zst | 38: 104 % (101-109) | 85 % | 51: 92 % (89-102) | 77 % |
| 1 | coverage | tmpfs | tar | 65: 103 % (96-108) | 82 % | 35: 109 % (108-110) | 87 % |
| 1 | coverage | tmpfs | tar.zst | 65: 101 % (98-108) | 83 % | 35: 106 % (101-109) | 89 % |
| 2 | plain | disk | tar | 73: 104 % (97-106) | 89 % | 27: 103 % (100-106) | 90 % |
| 2 | plain | disk | tar.zst | 73: 100 % (97-104) | 92 % | 27: 104 % (102-107) | 93 % |
| 2 | coverage | disk | tar | 39: 107 % (100-117) | 90 % | 30: 107 % (106-109) | 91 % |
| 2 | coverage | disk | tar.zst | 39: 102 % (99-105) | 89 % | 30: 105 % (104-107) | 92 % |
| 2 | plain | tmpfs | tar | 60: 104 % (102-105) | 86 % | 23: 106 % (105-107) | 88 % |
| 2 | plain | tmpfs | tar.zst | 60: 100 % (91-112) | 82 % | 23: 102 % (101-103) | 88 % |
| 2 | coverage | tmpfs | tar | 54: 105 % (103-113) | 84 % | 18: 109 % (108-111) | 88 % |
| 2 | coverage | tmpfs | tar.zst | 54: 107 % (100-108) | 88 % | 18: 106 % (103-107) | 88 % |

Single runs scattered from 53 % to 161 % at these loads. The
instrumented runs could not write their profiles -- the lane's user may
not make a folder at the top of `/srv/work` -- so they counted into
memory alone, which instrumented them all the same.

- **Coverage is no unfair judge.** The build measured for coverage read
  the same share as the plain one, a few points higher at the median if
  anything: what it instruments, it instruments on both sides, and the
  decoder it does not is the smaller part of either side's work. The
  budget is judged in both stages that run the test -- `affected`, in the
  build for tests, and `coverage`, in the build measured for coverage --
  and skipped in neither.
- **Disk or tmpfs moves the cost, not the speed.** On tmpfs the files'
  writes are cheaper, so the reader's own work is a larger part of the
  whole and the cost reads lower; the speed's medians are the same within
  their spread.
- **Reading the data in place gained a few points**: the medians rose
  from 100 %-107 % to 102 %-109 %, but for one. Zstandard decodes little
  of the engine's work away -- its decoder is fast, and the kernel's copy
  of each byte into the engine's message costs about what decoding it
  did -- so the share stays near 100 %, a tenth above the floor. The
  engine's other costs per byte are the files' own writes.
- **The least of a few counts was the wrong statistic.** It subtracts
  two minima taken at different times, and its result moved from 91 % to
  110 % across the same configurations whose medians stayed within 100 %
  to 107 %. The gate takes the median of paired runs instead. Its run
  count follows from the runs above: where a run falls under 90 % with
  probability *p*, the median of *n* falls there with the probability that
  more than half of them do. The worst configuration measured, *p* = 0.25
  (the Zstandard archive on tmpfs at load 51), gives 4.9 % for *n* = 9 and
  1.7 % for *n* = 15; over every run after the change, *p* = 0.075, both
  are below 0.1 %. The gate takes fifteen.

## Conclusion

- The data path is 64 KiB `SOCK_SEQPACKET` messages, each answer whole
  in one message and as many in a message as fit, read by the engine
  where they were received, an entry's data written from there. A change
  of channel would gain nothing a measurement here shows.
- The budgets hold in the build the gate runs at the median, and
  `tests/budgets.rs` holds them there in processor time: the first entry
  at its 95th percentile, and listing and extraction of what grows with
  an archive at the median of fifteen paired runs, in the `affected` and
  the `coverage` stage alike. Extraction of a Zstandard archive has a
  tenth of room above the floor and no more: a gate on a loaded machine
  finds its median under it rarely, not never -- under two in a hundred
  where a run falls under it one time in four.
- What a reader costs once an archive -- about a millisecond to start
  and end, a few more for a decoder's first buffers -- is outside the
  share by its definition, and inside the first entry's budget.
- Open: the release build's listing share on a machine of its own.

# 0615 -- The shell's search over two hundred installed apps, a keystroke's processor time

**Date:** 2027-01-01
**Question:** How much of its thread's processor time does a keystroke's
search of the overview take over two hundred installed applications,
now that the search reads the one table of the applications installed
(`atomos_desktop_entry::installed`) and never an entry's file -- the
figure the absolute budget `absolute-shell-app-search` of
`ci/budgets.tsv` is drawn from (archreview-r108 R108-11, roadmap
M22.537, the review's decision 8 of block uiportinterfaces)?
**Answer:** **2.51 to 2.54 ms a keystroke by the least of nine runs alone
on their core**, in a test build on a shared build machine; 2.66 to
3.99 ms by the least of every run where too few runs were alone, as the
machine's other work added to them. The budget is 4 ms: the next whole
millisecond above the figure but one, as `absolute-node-send-path` has
its own, and within the rulebook's half a frame at 60 Hz a keystroke
(R21.8).

## Input

- The test `a_keystroke_s_search_over_two_hundred_entries_keeps_to_its_budget`
  of `crates/atomos-shell-interface/tests/apps.rs`: two hundred entries
  written to a directory of their own (`org.example.App0.desktop` to
  `org.example.App199.desktop`, each `Name=Application <n>`,
  `GenericName=Tool`, `Keywords=one;two;three;`, `Comment=Does
  something`), read once into the table (`Installed::read`), untimed; then
  the five keystrokes of a word, `a`, `ap`, `app`, `appl`, `applic`, each
  searched in turn by `apps::found` for the first eight, as the overview
  asks it. Each run is the thread's processor time over the five
  searches (`held::thread_time`), divided by five.
- The runs as every absolute budget takes them
  (`atomos_testkit::budget::Absolute`, CONTRIBUTING §5d rule 45,
  measurement 0427): the test program run again for the one test, a
  process of its own held to one processor, nine runs alone on their core
  wanted, 27 at the most; the least of those alone, or of every run where
  fewer than nine were.
- The tree: the block uiportinterfaces on base 0c22042ea206, its fix
  round 1 staged, as `vm-run.sh` copied it (the runs of 2027-01-01
  22:13, 22:52 and 23:06).

## Hardware

atomos-build15, an Azure build machine: AMD EPYC 9V45 96-Core Processor,
64 processors (two hardware threads a core), 251 GiB of memory, Debian's
kernel 6.12.123+deb13-amd64, rustc 1.101.0 (4fe83d837 2026-12-22), the
test profile of the workspace (unoptimised). The machine was shared:
its load average over one minute 124 to 174 during the runs, other
lanes' builds and tests beside them.

## Command lines

From the workstation, each run of the block's copy on the VM:

```
VM_SLOT=lane39 ~/tcc/atomos-coordination/vm-run.sh /home/nick/tcc/atomos-uiportinterfaces -- bash -c '...'
```

and there, once for each reading, after `cat /proc/loadavg`:

```
cargo test --locked -p atomos-shell-interface --test apps a_keystroke_s_search_over_two_hundred_entries_keeps_to_its_budget -- --exact --nocapture
```

## Raw numbers

Each line is one run of the test as the judgement said it: how many of
its runs had their core to themselves, and its statistic in nanoseconds
a keystroke. Every run judged the test's first limit, 2 ms, which is
not the budget; the judgement's figure does not depend on the limit.

| Run | Load (1 min) | Alone | Statistic | ns a keystroke |
| --- | --- | --- | --- | --- |
| 22:13 (1) | -- | 0 of 19 | least of every run | 3,965,933 |
| 22:52 (1) | 174.27 | 0 of 19 | least of every run | 3,897,077 |
| 22:52 (2) | 171.37 | 0 of 19 | least of every run | 2,996,356 |
| 22:52 (3) | 171.37 | 0 of 19 | least of every run | 3,007,166 |
| 22:52 (4) | 169.18 | 0 of 19 | least of every run | 3,736,968 |
| 22:52 (5) | 169.18 | 0 of 19 | least of every run | 3,165,494 |
| 22:52 (6) | 169.18 | 0 of 19 | least of every run | 3,696,560 |
| 23:06 (1) | 133.91 | 9 of 10 | least of those alone | 2,529,301 |
| 23:06 (2) | 124.78 | 9 of 10 | least of those alone | 2,521,776 |
| 23:06 (3) | 124.78 | 9 of 10 | least of those alone | 2,535,785 |
| 23:06 (4) | 124.78 | 9 of 9 | least of those alone | 2,507,915 |
| 23:06 (5) | 124.78 | 4 of 23 | least of every run | 2,662,121 |
| 23:06 (6) | 124.78 | 0 of 19 | least of every run | 3,989,757 |
| 23:06 (7) | 124.72 | 0 of 19 | least of every run | 3,740,691 |
| 23:06 (8) | 134.83 | 0 of 19 | least of every run | 3,129,001 |
| 23:06 (9) | 134.83 | 0 of 19 | least of every run | 2,921,364 |

## Conclusion

- A keystroke's search over two hundred installed apps takes 2.51 to
  2.54 ms of its thread's processor time in a test build, by the least
  of nine runs alone on their core; four readings of nine alone agree
  within 1.1 %. Where the machine's other work left too few runs alone,
  every run's least read up to 3.99 ms: load only adds, as rule 45 says.
- The budget `absolute-shell-app-search` is 4 ms
  (`BUDGET_NANOSECONDS` in the test, `<= 0.004` in `ci/budgets.tsv`):
  the next whole millisecond above 2.54 ms but one, so that a machine of
  another processor does not fail it and a rise of three fifths is
  seen. It holds the search to the rulebook's half a frame at 60 Hz a
  keystroke (R21.8) with room to spare.
- No file is read per keystroke (the test
  `a_keystroke_s_search_opens_no_file` beside it counts it): the figure
  is the ranking's over the table alone.
- Not measured here: the shipped profile's figure, and the search on the
  machine the budgets stage reserves, which judges the budget there.

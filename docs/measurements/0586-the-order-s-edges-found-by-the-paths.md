# 0586 -- The order's edges found by the paths: `atomos validate`'s instructions

**Date:** 2026-12-31
**Question:** The order of a plan's steps (decision 0022) asked whether
one step must come before another of every ordered pair of steps, and each
pair compared every place one writes with every place the other reads or
writes (derivedonce's callgrind reading of 2026-12-30: `order::order`
62.8 M instructions of `atomos validate`'s 1,605 M over the schema's
reference project). What does finding the pairs whose places meet through
the paths the steps write take off -- over the reference, and over the
reference grown by 64 desks -- which of two forms of finding them, a trie
of the paths' names or the places sorted by path and searched by halves,
counts fewer, and does anything `validate` says change (roadmap M3.407)?
**Answer:** **1,523,000,000 instructions, `<= 1523000000`**, this
block's own count for the row `validate-instructions-reference` of
`ci/budgets.tsv`, which it does not set: two other blocks of its cut
lower the same row, so the row stays at 1,971,000,000 while the cut is
laid, and linejoin counts `atomos validate` once on the cut's last tree
and sets the row in the cut's closing commit, with this record,
foldtrainb6-sw's and needsonce's as its sources (the coordinator's
ruling of 2026-12-31 23:17). The bench's
instrument counts 1,514.7 M on the tree that
lands against 1,559.5 M on its base (-2.9 %), and 7,700.7 M against
8,020.5 M with the 64 desks (-4.0 %, 96.7 M a machine instead of 101.0 M).
The order itself, `order::order` and all it calls, falls from 69.6 M to
23.4 M over the reference (-66 %) and from 534.7 M to 222.0 M with the
desks (-58 %). The sorted places count 14 % more in the order than the
trie (26.7 M against 23.4 M; 1,515.6 M against 1,511.7 M whole), and the
trie is the form kept. What `validate` says is the same, byte for byte, of base,
trie and sorted places, on both projects.

## Input

The block placesorder's staged tree on develop 2e09ef8e6bc ("base" is
2e09ef8e6bc itself, the block's diff taken off in the same checkout):
what a plan's steps write entered once into
`atomos_modulekit::effects::PlaceTrie`, each step's own paths walked once
through it for the steps that write what it reads or takes over and that
write a directory it writes inside, and each step asked only of those, of
the step before it in its module, of the steps of the modules its `after`
names and of the steps that run a program (`atomos_engine::order::edges`).
The other form, measured against it: the same with `PlaceTrie`'s inside
replaced by the places in one vector sorted by path, a path's directories
and a directory's range below it found by binary search (the patch kept
in the run's log, `~/tcc/offload-logs/placesorder-measure2.log`); both
forms passed the crate's tests of the trie and of the order before they
were counted.

Two projects: a copy of `docs/schema/reference` (7 machines), and the copy
the bench grows by `atomos_synthetic::DESKS`, 64 desks (71 machines), as
measurement 0368 grew it.

## Hardware

atomos-build3, an Azure build VM: AMD EPYC 9V45, 64 logical processors,
Debian 13, rustc 1.101.0, Valgrind 3.24.0 (Debian 13's). A count of
instructions does not read the machine's load.

## Command lines

Each tree built as a release builds `atomos` (`cargo --locked xtask
release programs`), then the instrument:

```sh
cargo --locked xtask bench --count-validate . --into <dir>
```

which copies the reference, runs `atomos validate` there under callgrind,
judges the count by the tree's own row and counts the grown copy beside
it. For the order's own part, each tree built again with the release
profile's `strip = "none"` and `debug = "line-tables-only"` (code
generation the same), and each project run by hand:

```sh
cd <copy> && valgrind --tool=callgrind --callgrind-out-file=<out> \
  <atomos> validate .
callgrind_annotate --inclusive=yes --threshold=100 <out>
```

`validate`'s standard output of each such run compared by its MD5 sum.

## Results

The instrument (instructions; its own part is `atomos`'s own object):

| Tree | Reference (7) | Own part | With 64 desks (71) | A machine |
| --- | --- | --- | --- | --- |
| base 2e09ef8e6bc | 1,559,483,450 | 796,128,099 | 8,020,475,768 | 100,953,004 |
| the trie, as measured first | 1,512,894,203 | 750,320,929 | 7,695,441,986 | 96,602,309 |
| the trie, the tree that lands | 1,514,703,914 | 750,230,531 | 7,700,744,185 | 96,656,879 |

The tree that lands differs from the one measured first by two of the
review's mends only: the four answers of a pair of steps held as two
values of four cases rather than four flags, and the trie's name. Its own
part is 90,398 instructions lower; the whole is 1.8 M higher, the
instructions of the C library's `memcpy` moving between builds as
measurement 0492 found (their calls within 2 of each other).

By hand, with line tables (instructions, inclusive):

| Tree | Project | Whole | `order::order` |
| --- | --- | --- | --- |
| base | reference | 1,557,649,123 | 69,616,757 |
| trie | reference | 1,511,655,767 | 23,361,415 |
| sorted places | reference | 1,515,593,769 | 26,655,289 |
| base | with 64 desks | 8,003,886,040 | 534,670,833 |
| trie | with 64 desks | 7,693,604,887 | 222,036,996 |
| sorted places | with 64 desks | 7,722,712,581 | 250,867,635 |

What `validate` said: `5de600d79b62a6552777889b110e0f97` of the reference
and `4365c9f4019b4a5172e3809562dc5f08` of the grown copy, for each of the
three trees.

A first form, measured the same way before the review, asked each step of
the same steps but compared the two steps' places pair by pair for every
step asked: 1,542.8 M over the reference, the asking itself still about
35 M of it -- every step that runs a program, and every step that says
nothing of what it reads, is asked of every other, and each such pair
compared place by place. Finding each step's meetings once through the
trie and looking a pair up in them took 30 M more off.

## Reading

The order asked about 86 steps a plan whether each must come before each
other, and each pair compared the places each writes with those the other
reads and writes: the work grew with the square of the steps and again
with their places. Now a step's paths are walked once through the trie of
what the steps write, and what remains in proportion to the square of the
steps is a lookup a pair -- for the pairs a program, a step that reads
everywhere, the step before in a module or an `after` names -- and the
reasons' places, said only for an edge. The order's own part of
`validate` falls to a third over the reference; what is left of it is
finding the edges (16.1 M of the 23.4 M) and the graph of them, and the
choice among the orders they allow.

The trie counts fewer than the sorted places: a name looked up in a vertex
of few children is cheaper than a binary search over every place of the
plan, done once for every directory above a path.

The bound, 0.5 % above the instrument's count of the tree that lands,
rounded up to a million, as measurement 0492 set the row's first. The tree
counted is the one that lands but for this record and the index's row of
it and the roadmap's row, neither of which
the program reads, and the review's last mends of the tests and of the
comments, which the program is not built of.

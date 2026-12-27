# 0419 -- The fuel wall: what each built-in pays, and how long the default fuel lasts

**Date:** 2026-12-26, measured again 2026-12-27 after the review
**Question:** With the default fuel of 50 million, how long can one
render run when it spends that fuel on a single built-in that walks
text, a list or a table, each at its worst input? Does pricing work
rather than bytes bring every such render to about a second
([decision 0030](../decisions/0030-the-template-engine-is-ours.md),
"The work is bounded, always", as amended 2026-12-26), without running
atomos's own templates out of fuel or slowing them down?
**Answer:** **Yes, all but one case: `groupby` takes 1.01 s.** On the
base, one render of the default fuel ran up to 96 seconds (a list of
floats written out). It ran 74 s for `striptags` over named character
references and 33 s for `wordwrap`. Thirteen cases ran past five
seconds.

After the change:

- Every case ends within 0.88 s but one, the least of ten rounds: at most
  2.8 plain loops, where a plain loop takes 0.31 s.
- `groupby` over a hundred thousand texts takes 1.01 s, 3.3 plain loops:
  0.01 s, or 1 %, over the second, with each item's attribute path read
  and looked up and each comparison paid for. It sorts each item with its
  key and its group's value, three values to an item where `sort` moves
  one.
- `select`, `sum` and `format` on short text, the slowest cases at the
  first measurement (2.05, 1.88 and 1.59 s), now take 0.73, 0.74 and 0.78 s. Each item `select` tests pays
  the test's instruction and its call, each addition of `sum` an
  instruction, and each field of `format` a call: what the template
  doing the same would pay.
- `wordwrap` peaks at 17 MiB of live memory where it peaked at 156, and
  makes 81 allocations where it made 532 million. Its 17 MiB are three
  times its six-megabyte input, not below the three times the brief
  asked for: see "The fuel wall" below.
- atomos's own templates run as many instructions as before, within
  0.75 %, with the same allocations (two fewer for the website's layout).
  None of them runs out of fuel. The website's layout is slower in wall
  time, by 1.3 to 2.3 %, more than the spread of a VM at rest: see
  "atomos's own templates" below.

## Why it was measured

The adoptedoptimise study of atomos-jinja (strand jinja, findings 1, 4
and 10) found renders that ran for up to a minute on the default fuel.
The engine charged one fuel for each 64 bytes of text that was written,
made or read at once. That was the price of a copy
([measurement 0032](0032-paying-for-work-inside-values.md)). It was also
charged for text that a filter reads a character at a time against
Unicode's tables, reads as markup, or lays into lines, and that work is
ten to a hundred times slower per byte. Some walks were paid for nothing
at all: a float's shortest digits, a sort's comparisons, and a sort key
lowered before every comparison. The fuel bound the work's count, not
its time.

## What was measured

**The fuel wall.** Every built-in filter, test and function that walks
text, a list or a table is given its worst input: characters that need
Unicode's tables, many short words, many character references, many
floats, long keys to lower, the widest pad. Each input is set once and
then used in a loop that only the fuel ends:

```jinja
{% set s = <input> %}{% for a in range(100000) %}{% for b in range(100000) %}<body>{% endfor %}{% endfor %}
```

The cases and their inputs are `WALLS` in
`crates/atomos-jinja/tests/fuel.rs`. The case `loop` has no body: it is a
plain loop of instructions, the yardstick the others are read against.

**Two harnesses.** The fuel wall is run by two harnesses.

The repository's harness is the ignored test
`the_fuel_wall_of_every_built_in_that_walks_text_a_list_or_a_table`.
It runs each case in a process of its own and reports the seconds to
the fuel's end and the process's high-water mark of resident memory
(`VmHWM`). It reads a clock, so it is a measurement and never part of a
test run.

A scratch harness was used and never committed, the same one the
study used. It links the engine twice: once at the base `89351de8c1`
(vendored as `atomos-jinja-before`) and once with the change. It runs
the same cases in-process with a counting global allocator, which
reports allocations and peak live bytes. The repository cannot hold that
allocator, because it needs `unsafe impl GlobalAlloc`, and unsafe code is
confined to the modules CONTRIBUTING §3 names.

The counting allocator costs each allocation four atomic operations.
That slows the cases that allocate for every item: `select` ran 2.05 s
in it and 1.34 s in the repository's harness, in the same session. The
times "after" are therefore the repository harness's, and the scratch
harness gives the allocations, the peaks and the base's times.

Both use the workspace's release profile: fat LTO, one codegen unit,
`panic = "abort"`, overflow checks on, and the x86-64-v3 target.

**atomos's own templates.** The scratch harness also renders three of
atomos's own templates, each as atomos renders a file: an environment
made, the template compiled and rendered. The three are the firewall
ruleset, `NetworkManager.conf` and the website's `layout.html`, with
the study's contexts.

It measures them in two ways:

- **Wall time.** Each template is rendered by both engines in turns,
  three rounds, 31 samples of at least 10 ms each, reported as the
  median.
- **Instructions.** callgrind counts the instructions of a render as
  `Ir(200) - Ir(100)`, divided by 100. This count is deterministic,
  where the wall time on a shared VM is not.

## Setup

All runs are on build VMs of the Azure Spot fleet: 64 vCPUs of an AMD
EPYC 9V45, 251 GiB of memory, Debian 13, kernel 6.12.122+deb13-cloud-amd64.
Every measured process was pinned to vCPU 7 with `taskset`. The VMs
carried other lanes' work, so a case's time varies from round to round;
the least of several rounds is the one least disturbed.

- **The base's times** (`bench-10`) are from atomos-build2, at a load
  average of 54 on 64 vCPUs. Four cases were added after the review. The
  base's times of `indent-zero` and `trim-chars-short` are the least of
  five rounds on atomos-build11 (`bench-12`); those of `format-percent`
  and `attribute-path` are one round each on atomos-build8 (`bench-13`),
  at a load of 55.
- **The times after** are the least of ten rounds of the repository's
  harness: five on atomos-build11 (`bench-12`), at a load of 37 to 47,
  and five on atomos-build19 (`bench-14`), at 5 to 94. A case whose
  price changed after `bench-12` counts only rounds after the change:
  `format`'s cases those of `bench-13` and `bench-14`; `groupby` and
  `attribute-path` those of `bench-14` and five on atomos-build12
  (`tests-20`), at a load of 146 to 156.
- **Allocations and peaks after** are the scratch harness's, on
  atomos-build19 (`bench-14`). They do not depend on the load.

Earlier runs of the same harness came out in the same proportions:

- atomos-build19 at a load of 0.4;
- atomos-build21 at 9 to 17, about 20 % faster in absolute terms.

One run on atomos-build19 at a load of 138 was stopped and is not used.
callgrind's counts are the same on every VM to within 0.01 %.

## Results

### The fuel wall

Seconds until the default fuel ran out, per render. "before" is the
engine at the base `89351de8c1`, "after" is the change. "after / loop"
is the time against the plain loop, 0.309 s in the same rounds.

The allocation and peak columns come from the scratch harness's counting
allocator. They count only the render, not the input it was given. The
last column is the repository's harness: the process's resident
high-water mark, which includes the test program itself, about 4.4 MiB.

Every render ended out of fuel. The resident high-water mark is the
median of the rounds.

| Case | before s | after s | after / loop | before allocations | after allocations | before peak MiB | after peak MiB | VmHWM MiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| loop | 0.292 | 0.309 | 1.0 | 757 | 757 | 0.0 | 0.0 | 4.5 |
| upper | 0.077 | 0.014 | 0.0 | 251 | 73 | 22.9 | 22.9 | 27.1 |
| upper-expanding | 4.150 | 0.778 | 2.5 | 371 | 127 | 30.5 | 30.5 | 35.8 |
| lower | 0.084 | 0.011 | 0.0 | 251 | 73 | 22.9 | 22.9 | 27.1 |
| lower-sigma | 1.313 | 0.119 | 0.4 | 251 | 73 | 22.9 | 22.9 | 27.1 |
| title | 7.622 | 0.143 | 0.5 | 251 | 73 | 22.9 | 22.9 | 27.1 |
| capitalize | 0.095 | 0.034 | 0.1 | 451 | 95 | 22.9 | 22.9 | 34.7 |
| replace | 2.781 | 0.762 | 2.5 | 1,422 | 468 | 4.8 | 4.8 | 9.6 |
| replace-empty | 3.054 | 0.774 | 2.5 | 1,878 | 606 | 6.7 | 6.7 | 9.6 |
| trim | 4.082 | 0.213 | 0.7 | 51 | 51 | 15.3 | 15.3 | 19.2 |
| trim-chars | 2.438 | 0.296 | 1.0 | 451 | 76 | 15.3 | 15.3 | 19.1 |
| trim-many-chars | not run | 0.121 | 0.4 | -- | 347 | -- | 15.7 | 20.2 |
| split | 2.665 | 0.121 | 0.4 | 1,643 | 143 | 22.9 | 22.9 | 27.1 |
| split-separator | 1.607 | 0.083 | 0.3 | 28,304,874 | 2,200,438 | 17.6 | 17.6 | 22.3 |
| lines | 1.604 | 0.083 | 0.3 | 28,304,592 | 2,200,416 | 17.6 | 17.6 | 22.2 |
| reverse | 0.620 | 0.111 | 0.4 | 447 | 127 | 23.2 | 23.2 | 27.2 |
| center | 0.351 | 0.316 | 1.0 | 32,409 | 32,387 | 0.1 | 0.1 | 4.8 |
| center-text | 0.079 | 0.019 | 0.1 | 253 | 93 | 22.9 | 22.9 | 27.2 |
| truncate | 0.342 | 0.311 | 1.0 | 293 | 293 | 30.5 | 30.5 | 28.4 |
| wordwrap | 32.929 | 0.845 | 2.7 | 532,008,831 | 81 | 155.9 | 17.2 | 21.3 |
| wordwrap-unicode | 25.478 | 0.682 | 2.2 | 400,006,653 | 75 | 165.4 | 22.9 | 27.1 |
| wordcount | 23.233 | 0.186 | 0.6 | 50 | 50 | 22.9 | 22.9 | 26.7 |
| wordcount-unicode | 14.820 | 0.143 | 0.5 | 50 | 50 | 24.8 | 24.8 | 28.8 |
| urlencode | 4.022 | 0.879 | 2.8 | 691 | 203 | 15.3 | 15.3 | 20.7 |
| urlencode-table | 0.981 | 0.125 | 0.4 | 1,650 | 198 | 17.2 | 17.2 | 27.2 |
| striptags-references | 52.150 | 0.756 | 2.4 | 454,001,190 | 110 | 32.4 | 32.4 | 38.5 |
| striptags-names | 73.566 | 0.230 | 0.7 | 75,000,561 | 116 | 38.2 | 38.2 | 42.7 |
| striptags-tags | 1.494 | 0.186 | 0.6 | 551 | 106 | 38.2 | 38.2 | 42.5 |
| striptags-comments | 1.149 | 0.136 | 0.4 | 551 | 106 | 38.2 | 38.2 | 42.2 |
| striptags-spaces | 2.534 | 0.208 | 0.7 | 551 | 106 | 38.2 | 38.2 | 42.7 |
| escape | 2.390 | 0.708 | 2.3 | 299 | 163 | 34.4 | 34.4 | 42.0 |
| forceescape | 1.595 | 0.484 | 1.6 | 1,477 | 695 | 35.1 | 35.1 | 40.6 |
| indent | 0.091 | 0.081 | 0.3 | 603 | 110 | 15.6 | 6.7 | 11.0 |
| indent-zero | 2.739 | 0.396 | 1.3 | 1,530 | 66 | 301.8 | 45.8 | 50.3 |
| format-percent | 2.155 | 0.214 | 0.7 | 911 | 115 | 26.7 | 19.1 | 19.5 |
| format-width | 0.840 | 0.331 | 1.1 | 97,129 | 80,814 | 0.1 | 0.1 | 4.8 |
| format-text | 0.112 | 0.059 | 0.2 | 653 | 153 | 22.9 | 22.9 | 34.6 |
| tojson | 0.458 | 0.159 | 0.5 | 2,067 | 787 | 28.6 | 29.4 | 30.1 |
| tojson-unicode | 4.994 | 0.608 | 2.0 | 1,971 | 488 | 31.3 | 31.3 | 32.9 |
| xmlattr | 2.772 | 0.810 | 2.6 | 2,185 | 969 | 24.8 | 24.8 | 30.0 |
| string-floats | 96.383 | 0.828 | 2.7 | 407,056,725 | 26,413 | 0.2 | 0.2 | 5.1 |
| batch-floats | 58.310 | 0.823 | 2.7 | 256,654,513 | 115,064 | 0.3 | 0.3 | 5.1 |
| string-texts | 5.593 | 0.529 | 1.7 | 25,821 | 5,343 | 1.8 | 1.8 | 6.2 |
| join | 0.439 | 0.293 | 0.9 | 2,405 | 2,405 | 18.8 | 18.8 | 23.4 |
| int | 6.616 | 0.249 | 0.8 | 451 | 77 | 22.9 | 22.9 | 26.7 |
| float | 6.173 | 0.243 | 0.8 | 451 | 77 | 22.9 | 22.9 | 27.1 |
| length | 0.062 | 0.048 | 0.2 | 50 | 50 | 30.5 | 30.5 | 34.3 |
| list | 0.361 | 0.253 | 0.8 | 4,231 | 4,231 | 3.1 | 3.1 | 7.2 |
| sort | 3.680 | 0.680 | 2.2 | 24,899,305 | 200,558 | 11.5 | 11.5 | 14.1 |
| sort-long | 1.337 | 0.219 | 0.7 | 12,500,813 | 2,200,195 | 14.1 | 14.1 | 18.2 |
| unique | 5.414 | 0.365 | 1.2 | 14,518,374 | 401,331 | 11.9 | 11.9 | 16.6 |
| unique-long | 1.618 | 0.087 | 0.3 | 19,901,653 | 2,300,245 | 2.3 | 2.3 | 6.7 |
| dictsort | 4.010 | 0.684 | 2.2 | 22,336,656 | 4,740,346 | 28.9 | 28.9 | 37.9 |
| min | 1.529 | 0.222 | 0.7 | 14,297,744 | 2,200,129 | 13.0 | 13.0 | 18.3 |
| groupby | 3.959 | 1.014 | 3.3 | 33,205,404 | 6,393,796 | 16.0 | 18.2 | 22.2 |
| map | 2.696 | 0.239 | 0.8 | 30,001,163 | 3,257,314 | 16.0 | 16.0 | 22.1 |
| select | 2.667 | 0.726 | 2.3 | 19,804,217 | 2,479 | 6.1 | 6.1 | 10.1 |
| sum | 2.143 | 0.742 | 2.4 | 1,045 | 551 | 4.6 | 4.6 | 9.1 |
| attribute-path | 35.566 | 0.749 | 2.4 | 792,002,871 | 32,000,176 | 22.9 | 22.9 | 26.7 |
| in | 2.286 | 0.463 | 1.5 | 1,647 | 455 | 15.3 | 15.3 | 19.1 |
| is-lower | 1.085 | 0.048 | 0.2 | 50 | 50 | 15.3 | 15.3 | 19.1 |
| equal | 0.110 | 0.082 | 0.3 | 451 | 451 | 22.9 | 22.9 | 26.7 |
| slice-reverse | 1.579 | 0.237 | 0.8 | 554 | 159 | 30.5 | 30.5 | 36.2 |
| index | 0.071 | 0.038 | 0.1 | 448 | 448 | 15.3 | 15.3 | 19.1 |
| upper-short | 0.914 | 0.565 | 1.8 | 7,096,618 | 5,516,165 | 0.0 | 0.0 | 4.6 |
| title-short | 1.631 | 0.460 | 1.5 | 21,125,017 | 4,500,225 | 0.0 | 0.0 | 4.6 |
| wordwrap-short | 3.717 | 0.680 | 2.2 | 55,565,295 | 4,125,430 | 0.0 | 0.0 | 4.5 |
| wordcount-short | 0.851 | 0.388 | 1.3 | 332 | 244 | 0.0 | 0.0 | 4.5 |
| striptags-short | 2.675 | 0.546 | 1.8 | 35,500,329 | 14,229,148 | 0.0 | 0.0 | 4.5 |
| urlencode-short | 1.323 | 0.562 | 1.8 | 14,083,454 | 9,892,064 | 0.0 | 0.0 | 4.5 |
| format-short | 2.272 | 0.780 | 2.5 | 30,869,739 | 16,501,078 | 0.0 | 0.0 | 4.5 |
| trim-chars-short | 1.291 | 0.414 | 1.3 | 18,686,046 | 3,321,590 | 0.0 | 0.0 | 4.6 |
| float-short | 1.598 | 0.474 | 1.5 | 7,078,281 | 3,103,789 | 0.0 | 0.0 | 4.5 |

`groupby` is the one case over the second. Its sort moves each item with
its key and its group's value, three values, where `sort` moves one and
takes 0.68 s. That the moves are the difference is likely, not proven.

`wordwrap`'s peak of 17.2 MiB is three times its input of six million
bytes. The input, held by `s`, is one of the three. The walk holds
another, the text it lays into lines, and the third is that text copied
into the value it answers, as every filter's text is copied. The walk's
own peak is therefore twice its input; with the input held, it reaches
three times, the brief's "below three times" not met. `indent-zero`
holds the same three: 45.8 MiB over sixteen million bytes.

`indent` over a width of nought, which the review found unpaid for,
built a list of sixteen million lines each pass and peaked at 302 MiB.
It now pays for its two walks over the text, to count the lines and to
lay them, and holds none of the lines.

Two more walks were found unpaid by a review of this change. An
attribute's path, as `map(attribute=...)`, `selectattr`, `sum`,
`groupby` and `sort` take one, was read at the rate of a copy and its
parts looked up for nothing: `attribute-path`, a path of four million
parts, ran 35.6 s on the base. Each part now pays an instruction and
the path is read a character at a time: 0.75 s. And `format`'s own text
was paid for only as a copy, though every byte of it is looked at for a
`%` and each `%%` written as one: `format-percent`, 2.16 s on the base,
takes 0.21 s with the text paid for as read a character at a time.

`trim-many-chars` was not run on the base, because the wall loops until
the fuel runs out. On the base, each character of the text was compared
with each character `trim` was handed. The wall's input is 4 million
characters of text and 2,000,001 to trim (2.8 MB), so one render of it would
make some 10^13 comparisons.

One render of a smaller form was timed instead: the same text, trimmed
by 20,001 characters, written in the template as escapes:
`{% set s = '\u03a3' * 4000000 %}{{ s|trim('\u00e9\U0001f600abcdefgh' *
2000 ~ '\u03a3')|length }}`. It took 2.620 s on the base and 0.014 s
after.

### atomos's own templates

Each render is made as atomos makes it: environment, compile, render.
Wall times are medians of 31 samples, for each of three rounds that
alternate the two engines. Instructions are callgrind's, a render.

| Template | before ns | after ns | allocations before / after | instructions before | instructions after | change |
| --- | --- | --- | ---: | ---: | ---: | ---: |
| firewall ruleset | 10,260, 10,070, 10,166 | 10,269, 10,016, 10,252 | 103 / 103 | 175,478 | 176,774 | +0.74 % |
| `NetworkManager.conf` | 4,429, 4,307, 4,400 | 4,363, 4,204, 4,180 | 41 / 41 | 72,178 | 72,179 | +0.00 % |
| site `layout.html` | 60,124, 59,758, 59,547 | 61,241, 61,002, 60,293 | 564 / 562 | 1,058,431 | 1,053,289 | -0.49 % |

The rounds on atomos-build21 gave these medians:

| Template | before ns | after ns |
| --- | --- | --- |
| firewall ruleset | 8,931 to 9,064 | 8,915 to 9,106 |
| `NetworkManager.conf` | 3,800 to 3,851 | 3,598 to 3,653 |
| site `layout.html` | 52,250 to 52,385 | 53,206 to 53,483 |

The firewall's 1,296 more instructions a render are its calls, each now
paid for, and its comparisons of keys. After the reviews' changes, on
the final code, the counts on atomos-build11 (`bench-15`) were 176,774,
72,173 and 1,053,295: the same to within 6 instructions. Each template
rendered as on the base, byte for byte, and none ran out of fuel.

The website's layout is slower in wall time in all six pairs of rounds,
on two VMs: by 1.3 to 2.3 %. Between two rounds of the same engine on
atomos-build21, at the lower load, the medians spread by 0.3 to 0.5 %;
the 2.5 % of atomos-build2 is that VM's load. The slowdown is therefore
the change's, and it stays: the brief's "none may slow beyond the
spread" is not met for the layout. Its cause is not proven. It is not
instructions executed: the layout runs 0.49 % fewer. What the change
adds to it is a spend of the thread's fuel for each value escaped and
each key compared, a load and a store each, which callgrind counts
among the instructions; the rest of the time is how the code lies in
the processor's caches and its branch predictor, which no instruction
count shows. The firewall's and `NetworkManager.conf`'s times are within
the spread. The rounds of `bench-11`, on atomos-build19 at a load of
48 to 65, spread by more than 10 % between rounds of one engine and are
not used for wall time.

## What changed

The price table (`crates/atomos-jinja/src/vm/fuel.rs`, `Walk`):

| Walk | Bytes a fuel | What the slowest case of it is, after |
| --- | ---: | --- |
| copied, compared, counted | 64 | `join` 0.29 s, `list` 0.25 s |
| searched for a needle | 16 | `in` 0.46 s |
| read a character at a time | 4 | `xmlattr` 0.81 s, `replace` 0.76 s, `escape` 0.71 s, `indent` over a width of nought 0.40 s, `format`'s own text 0.21 s |
| transformed: markup, lines, case, escapes into several bytes, a set of characters | 2 | `urlencode` 0.88 s, `wordwrap` 0.85 s, `upper` over U+0390 0.78 s, `striptags` 0.76 s, `tojson` past ASCII 0.61 s |
| a float written out | 8 a float | `\|string` of floats 0.83 s |
| a comparison that orders two values | 1 | `dictsort` 0.68 s, `sort` 0.68 s |
| a call of a filter, a test or a function, and a field of `format` | 1 | `format` on short text 0.78 s |
| work a filter does with each item, as the template would pay for it: an item tested 2, an addition 1, each part of an attribute's path 1 and the path read a character at a time | | `groupby` 1.01 s, an attribute's path 0.75 s, `sum` 0.74 s, `select` 0.73 s |

What was made fast:

- `wordwrap` lays lines over byte offsets of the text, with no
  `Vec<char>` and no copy of a word.
- `striptags` finds a character reference's longest name by narrowing a
  sorted range, with no allocation an entity.
- Python's Unicode tables of the first plane are bitmaps made when the
  engine is compiled.
- `title` walks ASCII a byte at a time.
- A sort key is lowered only where lowering changes it.
- `trim` with characters looks each up in a table: ASCII's, and the
  others in order, with nothing made beyond them.
- `indent` holds none of the lines it lays.
- `select` makes one list of a test's arguments for all its items.
- Padding is reserved once.
- A float's tie between two shortest forms is found exactly in integers,
  where 800 digits were written.
- `tojson` escapes in one pass.

## What follows

The default fuel now ends a render within about a second whatever the
render spends it on, with `groupby` 1 % past it. Decision 0030 records
the prices as amended on 2026-12-26.

Left open, and recorded in roadmap M3.295:

- **`groupby`:** 1.01 s, 3.3 plain loops.
- **The website's layout:** 1.3 to 2.3 % slower in wall time.
- **`wordwrap`'s peak:** three times its input, with the input held.
- **A table made by `chain` of chained tables:** looked up key by key in
  each of its tables when it is walked. A chain of five hundred merges,
  which rendered on the base, now runs out of fuel. `tests/api.rs` holds
  three hundred.

## Commands

The repository's harness, on a build VM:

```sh
taskset -c 7 cargo test --release --locked -p atomos-jinja --test fuel -- --ignored --nocapture --test-threads=1
```

Ten rounds of it give the times after, the least of each case's ten.
One case alone, in the process the test runs in:

```sh
ATOMOS_FUEL_WALL_CASE=groupby taskset -c 7 cargo test --release --locked -p atomos-jinja --test fuel -- --ignored --nocapture --exact the_fuel_wall_of_every_built_in_that_walks_text_a_list_or_a_table
```

The scratch harness is a Cargo project of its own, beside the
repository's crates, with its own `[workspace]` and the workspace's
release profile. Its dependencies are the engine twice:

```toml
[dependencies]
after = { package = "atomos-jinja", path = "../crates/atomos-jinja" }
before = { package = "atomos-jinja-before", path = "before" }
```

`before/` is `git archive 89351de8c1 crates/atomos-jinja/src`, under a
`Cargo.toml` of its own named `atomos-jinja-before` with `[lib] name =
"before"`. The program copies `WALLS` from `tests/fuel.rs`, and holds the
study's three templates and contexts and a counting global allocator.

```sh
cargo build --release --locked
b=$CARGO_TARGET_DIR/release/jinjafuelbench
taskset -c 7 $b speed
prlimit --as=8589934592:unlimited taskset -c 7 $b wall-after
prlimit --as=8589934592:unlimited taskset -c 7 $b wall-before -trim-many-chars
prlimit --as=8589934592:unlimited taskset -c 7 $b wall-before indent-zero
prlimit --as=8589934592:unlimited taskset -c 7 $b wall-before attribute-path
prlimit --as=8589934592:unlimited taskset -c 7 $b once before "<template>"
valgrind --tool=callgrind --callgrind-out-file=/dev/null $b loop <template> <before|after> <100|200>
```

The raw outputs, with every run that was stopped or lost, are kept in
the lane's logs (`bench-1` to `bench-15`, `tests-20`, `wall-before`, `wall-after-1`
to `-4`).

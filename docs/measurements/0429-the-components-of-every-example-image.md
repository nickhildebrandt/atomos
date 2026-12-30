# 0429 -- The components of every example image

**Date:** 2026-12-26, counted again on develop 2026-12-30
**Question:** Of how many components is each example image composed --
Debian's packages and what atomos laid itself, as each machine's build
record names them -- and how many bytes do its files take? The count is
the bound of each image's count gate, `components-<example>-<machine>` of
`ci/budgets.tsv` ([decision
0279](../decisions/0279-the-rules-and-checks-of-the-test-strategy.md),
question 12.4: the image's size is gated by its components; bytes are said,
never gated).
**Answer:** **From 168 components, ci's runner, to 655, the laptop
desktop.** Fourteen machines of the six examples, each counted at its
first build from a checkout of develop a75bfb80b52; the bound of each row
is that count. A server's image holds 213 to 260 components, a kiosk, a
desk or the company's laptop 312 to 372, the laptop desktop 655; their
files take 192 MiB to 1,046 MiB. The first count, on e9dfcf88b2 four days
earlier, is kept below: since then develop laid three programs more in
every image and changed what some examples install.

## Input

The tree of this block (standardsbudgetgates) moved onto develop
a75bfb80b52, its programs built debug and release with the atomos Manual
and the atomos Desktop laid beside them as the effect stage lays them
(`vm-qemu.sh`), on atomos-build10, 2026-12-30 from 02:44 to 03:28 CET. The
test is each example's
`warmed::the_example_<name>_is_built_from_a_checkout`
(`crates/atomos-cli/tests/qemu/warmed.rs`), which builds the example from
a checkout and reads each machine's record, `<machine>.manifest.json`: the
entries of its `packages` list (Debian's packages installed), of its
`laid` list (what atomos laid itself -- its programs, objects and trees),
and the sum of its `outputs`' bytes. It says all three of every machine
before it reads a bound:

```sh
vm-qemu.sh <worktree> -- -p atomos-cli --features qemu --test qemu -- \
  warmed::an_image_of_a_component warmed::the_example_ --test-threads=1
```

The run failed by design for every example: the rows still held the first
count, and each test refused the first machine beyond its row, naming what
came in and what went out since that count; the company, new on develop,
had no rows yet.

## Results

| Example | Machine | Components | Debian's packages | Laid by atomos | Its files, bytes |
| --- | --- | ---: | ---: | ---: | ---: |
| ci | runner | 168 | 162 | 6 | 200,937,152 |
| company | files | 213 | 202 | 11 | 290,199,264 |
| company | gw-berlin | 245 | 232 | 13 | 317,523,680 |
| company | gw-vienna | 245 | 232 | 13 | 317,520,608 |
| company | gw-zurich | 245 | 232 | 13 | 317,520,608 |
| company | laptop | 372 | 362 | 10 | 569,828,064 |
| laptop-desktop | kq7zvx | 655 | 619 | 36 | 1,096,562,912 |
| lobby | kiosk01 | 343 | 334 | 9 | 563,911,888 |
| office | gw01 | 258 | 245 | 13 | 321,622,752 |
| office | files | 213 | 202 | 11 | 290,195,168 |
| studio | router | 260 | 245 | 15 | 322,749,664 |
| studio | files | 226 | 214 | 12 | 294,465,248 |
| studio | intranet | 228 | 216 | 12 | 304,433,376 |
| studio | desk | 312 | 302 | 10 | 426,528,992 |

What came in and went out since the first count, as the refusals and the
lists of `crates/atomos-cli/tests/golden/components/` name it:

- **In every image, three programs laid**: `atomos-node-health`,
  `atomos-power` and `atomos-setup`; the office's file server and the
  studio's file server, intranet and desk also `atomos-node`.
- **The laptop desktop** eight more of atomos's own programs
  (`atomos-calculator-answers`, `atomos-clipboard-history`,
  `atomos-console-host`, `atomos-greeter`, `atomos-login`,
  `atomos-picture-loader`, `atomos-search`, `atomos-search-feed`) and five
  of Debian's packages (`fonts-noto-cjk`, `fonts-noto-core`,
  `fonts-noto-mono`, `libglib2.0-data`, `libgweather-4-common`).
- **Went out**: the office's gateway `tcpdump`, `vim` and the four
  packages they brought, and the studio's desk `firefox-esr` and the 57
  libraries, fonts and themes it brought -- each dropped from the
  example's `packages` on develop; the studio's router `wireguard-tools`,
  which its configuration on develop no longer brings.

### The first count, 2026-12-26

On e9dfcf88b2, atomos-build14, 2026-12-26: a first run of every example
from 16:38 to 16:49 CET, and a second of the office and the studio from
17:02 to 17:07. The office's gateway said 261 components, 251 and 10, and
364,296,400 bytes in both runs: the count is the configuration's, not the
run's.

| Example | Machine | Components | Debian's packages | Laid by atomos | Its files, bytes |
| --- | --- | ---: | ---: | ---: | ---: |
| ci | runner | 165 | 162 | 3 | 229,965,520 |
| laptop-desktop | kq7zvx | 639 | 614 | 25 | 979,821,264 |
| lobby | kiosk01 | 340 | 334 | 6 | 562,496,720 |
| office | gw01 | 261 | 251 | 10 | 364,296,400 |
| office | files | 209 | 202 | 7 | 317,219,536 |
| studio | router | 258 | 246 | 12 | 350,692,560 |
| studio | files | 222 | 214 | 8 | 321,494,736 |
| studio | intranet | 224 | 216 | 8 | 331,544,784 |
| studio | desk | 366 | 360 | 6 | 560,034,000 |

## Reading

- **Each row's bound is its count**, `<= n`, marked `follows:
  configuration`: a component more stands only with the reason its change
  cites in the row's why (C-BUDGETS-2), and needs no grant. Fewer pass, and
  the row may be tightened with them.
- **The count is the interim one.** Decision 0279's correction of
  2026-12-23 counts components -- recipes and their outputs in the
  composition record (M15.60) -- not Debian's packages; until that record
  is written into the image and M24.29 ends Debian's part, the build
  record's packages and what atomos laid are the components it names.
- **Debian's archive is a cause of its own.** The effect stage builds
  the examples against the archive as it is; no lock list is committed. A
  point release or a security update that brings a dependency raises an
  image's count with no change of the tree, in every lane's landing at
  once. The refusal therefore names what came in and what went out since
  this count, against the composition counted here, kept beside the test
  in `crates/atomos-cli/tests/golden/components/<example>-<machine>`: the
  archive's cause is read off the message, and the row is raised with it.
  Once the committed lock list exists, the count follows it.
- **A count holds the number, not the set**: a component swapped for
  another passes without a reason. The dependency model's why-chain of
  each component, once the composition record carries it, closes that
  (roadmap M0.471).
- **Bytes are said beside the count and never gated** (the owner,
  2026-12-22: every codec ships): the laptop desktop's 1,046 MiB and the
  runner's 192 MiB are recorded here so that a later record can compare.

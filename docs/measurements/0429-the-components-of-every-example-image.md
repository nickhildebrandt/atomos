# 0429 -- The components of every example image

**Date:** 2026-12-26, counted again on develop 2026-12-30, on 1e482aeb1c7 and on 81651c06816 2027-01-01
**Question:** Of how many components is each example image composed --
Debian's packages and what atomos laid itself, as each machine's build
record names them -- and how many bytes do its files take? The count is
the bound of each image's count gate, `components-<example>-<machine>` of
`ci/budgets.tsv` ([decision
0279](../decisions/0279-the-rules-and-checks-of-the-test-strategy.md),
question 12.4: the image's size is gated by its components; bytes are said,
never gated).
**Answer:** **From 178 components, ci's runner, to 642, the laptop
desktop.** Fourteen machines of the six examples, each counted at its
first build from a checkout of 1e482aeb1c7 (2027-01-01), and four of them
again, two components more each, on 81651c06816 (lj-cut8's tip), the tree
this block lands on; the bound of each row is its machine's newer count.
A server's image holds 207 to 260 components, a kiosk, a desk or the
company's laptop 308 to 354, the laptop desktop 642; their files take
192 MiB to 1,105 MiB. The counts
of develop a75bfb80b52 (2026-12-30) and the first count, on e9dfcf88b2
(2026-12-26), are kept below: between them develop laid three programs
more in every image and changed what some examples install, and since
a75bfb80b52 the firmware and the processors' microcode are laid by atomos
in place of Debian's packages.

## Input

The count of develop a75bfb80b52 (the counts of 1e482aeb1c7 and
81651c06816, which the rows hold, are said with their runs under Results,
by the same tests). The tree of
this block (standardsbudgetgates) moved onto develop a75bfb80b52, its
programs built debug and release with the atomos Manual and the atomos
Desktop laid beside them as the effect stage lays them (`vm-qemu.sh`), on
atomos-build10, 2026-12-30 from 02:44 to 03:28 CET. The test is each
example's `warmed::the_example_<name>_is_built_from_a_checkout`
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

### The count on lj-cut8's tip 81651c06816, 2027-01-01

The block laid again on 81651c06816 by train foldtrainb68 (laid on it by
meaning; cut 8's front). Run without blessing by the command above,
atomos-build14, 2027-01-01 from 06:26 to 07:00 CET: the breaker, ci and the
office ok; the company's laptop, the laptop desktop, the lobby's kiosk and
the studio's desk each refused two components beyond its row, and every
other machine said held within its count. In each of the four the same
came in and went out since 1e482aeb1c7: in, `laid atomos-resident` and
`package apparmor` -- both laid by the base since, atomos's resident
holder of the way to sleep and AppArmor's parser for the one loader of
the enforced profiles -- and Debian's kernel 6.12.124 in place of
6.12.123, a point release of the archive. Their lists were written to
what the refusals name, which is what `ATOMOS_BLESS=1` writes where a
build holds more, and their rows raised with them:

| Example | Machine | Components | Debian's packages | Laid by atomos | Its files, bytes |
| --- | --- | ---: | ---: | ---: | ---: |
| company | files | 207 | 194 | 13 | 297,026,784 |
| company | gw-berlin | 242 | 225 | 17 | 324,587,744 |
| company | gw-vienna | 243 | 225 | 18 | 325,907,680 |
| company | gw-zurich | 243 | 225 | 18 | 325,907,680 |
| company | laptop | 310 | 296 | 14 | 441,479,392 |
| laptop-desktop | kq7zvx | 642 | 602 | 40 | 1,158,691,552 |
| lobby | kiosk01 | 354 | 342 | 12 | 607,157,968 |
| studio | router | 260 | 240 | 20 | 331,585,760 |
| studio | files | 224 | 209 | 15 | 303,180,000 |
| studio | intranet | 225 | 211 | 14 | 312,775,392 |
| studio | desk | 308 | 294 | 14 | 434,741,472 |

ci's runner and the office's machines passed; a passing test says
nothing, so their counts stand as on 1e482aeb1c7, below. The other
machines' lists keep 6.12.123: a swap within the count passes.

### The count on 1e482aeb1c7, 2027-01-01

The count the rows held before. On 1e482aeb1c7 (cut 7's last tree, line.base of
2027-01-01), the block laid on it by train foldtrainonejudge,
atomos-build21, 2027-01-01 from 03:28 to 04:17 CET, by the examples' tests
(`warmed::the_example_`) run with `ATOMOS_BLESS=1` after each list was
removed, so that every list was written anew from the build; the rows were
then set to the counts. A run that does not bless, on atomos-build21 from
04:21 to 04:46 CET, held every machine to its row: the breaker and the
tests of ci and the office ok, those of the company, the laptop desktop,
the lobby and the studio red only after the count, at the recipe list's
check of the sources (a red of the base, with its row in the list of open
reds).

| Example | Machine | Components | Debian's packages | Laid by atomos | Its files, bytes |
| --- | --- | ---: | ---: | ---: | ---: |
| ci | runner | 178 | 172 | 6 | 201,227,456 |
| company | files | 207 | 194 | 13 | 296,593,632 |
| company | gw-berlin | 242 | 225 | 17 | 324,200,672 |
| company | gw-vienna | 243 | 225 | 18 | 325,394,656 |
| company | gw-zurich | 243 | 225 | 18 | 325,394,656 |
| company | laptop | 308 | 295 | 13 | 439,962,336 |
| laptop-desktop | kq7zvx | 640 | 601 | 39 | 1,157,137,120 |
| lobby | kiosk01 | 352 | 341 | 11 | 605,801,680 |
| office | gw01 | 257 | 240 | 17 | 329,520,352 |
| office | files | 207 | 194 | 13 | 296,593,120 |
| studio | router | 260 | 240 | 20 | 331,139,808 |
| studio | files | 224 | 209 | 15 | 302,733,024 |
| studio | intranet | 225 | 211 | 14 | 312,333,024 |
| studio | desk | 306 | 293 | 13 | 433,224,416 |

What came in and went out since develop a75bfb80b52, as the lists of
`crates/atomos-cli/tests/golden/components/` name it:

- **In every image but ci's runner**: the processors' microcode and the firmware laid by
  atomos (`laid intel-microcode`, `laid linux-firmware`) in place of
  Debian's `amd64-microcode`, `intel-microcode`, `iucode-tool` and its
  `firmware-*` packages; the kernel 6.12.123 in place of 6.12.122.
- **The servers and ci's runner**: `apparmor` in; on ci's runner, the
  company's file server and gateways and the office's file server
  `procps`, `libproc2-0` and on some `libncursesw6` out. ci's runner and
  the lobby's kiosk also the TPM's libraries (`libtss2-*`, `tpm-udev`),
  the laptop desktop three of them (`libtss2-tcti-libtpms0t64`,
  `libtss2-tcti-spi-helper0t64`, `libtss2-tctildr0t64`).
- **The desks and laptops**: `intel-media-va-driver-non-free` in place of
  `intel-media-va-driver`, `laid sof-bin` in place of `firmware-sof-signed`;
  the company's laptop without `firefox-esr` and the 57 libraries, fonts
  and themes it brought; the laptop desktop `laid atomos-operations` and
  `fonts-noto-color-emoji` in, `laid atomos-camera`, the Noto CJK, core and
  mono fonts and `libsecret` out; the lobby's kiosk also
  `fonts-noto-color-emoji`.
- **The gateways and the studio's router** also `laid atomos-lease-names`
  and `laid atomos-unbound-reload`; the company's gateways of Vienna and
  Zurich `laid atomos-node`; the studio's file server and router
  `laid atomos-backup`.

### The count on develop a75bfb80b52, 2026-12-30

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
  2026-12-22: every codec ships): the laptop desktop's 1,105 MiB and the
  runner's 192 MiB are recorded here so that a later record can compare.

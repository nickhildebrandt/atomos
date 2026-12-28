# 0438 -- The starts and the image with the faces and without

**Date:** 2026-12-27
**Question:** What do the faces of every script and colour emoji (the
fonts library; the owner, 2026-12-26 17:02, D-20261226-1702) cost a desktop
image -- its root's size, the start of the shell's parts and of three apps,
their memory -- where they are used as well as where they are not: in a
person's session in English, in Simplified Chinese and in Hindi? Is any
start slower by more than 20 ms, or a font cache built at a login (the
brief's reds)?
**Answer, measured again on 2026-12-29 by the one rule of runs** (decision
0343: 45 pairs a program, judged by the confidence sequence at 99 %;
[below](#measured-again-by-the-one-rule-of-runs-2026-12-29)): **no start
costs more than 20 ms by the faces, by its median, in any of the three
sessions, and the test passes in each.** 24 of the 27 programs' starts lie
within the bound decisively; the Calculator in English and in Chinese and
the Text Editor in Chinese lie within it not decisively, their sequences
reaching above it (to +20.5, +40.7 and +27.1 ms), their medians +3.0,
+13.6 and -6.0 ms. fontconfig's own work is 0.3 to 0.7 ms less with the
faces in every session.

**Answer, measured again on the evening of 2026-12-27** (the fonts
library the image's one source of Noto, its documents' faces among the
faces; [below](#measured-again-the-evening-of-2026-12-27)): **no start
costs more than 20 ms by the faces, by its median, where they cost most --
in Simplified Chinese, measured with 80 pairs a program: Files +9.1 ms,
its interval +1.9 to +14.1 wholly below the bound; the Text Editor +7.5
and the Calculator +15.3, within, not decisively; the shell's parts -1.0
to +2.3.** With the test's 20 pairs, three complete runs of all three
sessions put one to four of the apps' medians above the bound, every one
not decisively, and the test failed in each: the apps' paired medians
swing by about 50 ms from run to run even in English, where nothing of
the faces is mapped. The shell's parts and fontconfig hold the bound in
every run. The faces the documents add cost nothing measurable: a Chinese
session with them and without them, all else the same, keeps every median
within (-16.9 to +9.7 ms). The desktop's image shrinks by 37.3 MB, 3.6 %,
by the ruling that brought them ([0159](0159-the-size-of-a-desktop-image.md)).

**Answer of the morning's measurement:** **No program's start costs more than 20 ms by the faces in
any of the three sessions, by its median; no cache is built at a login; the root grows by 24 MB, 3.8 %.**
For each of nine programs on a machine of each locale, the median of 20
paired differences lies between -20.5 and +15.0 ms. Its 95 % interval lies
below the bound for every one of the shell's parts but one in each
locale, and for fontconfig. For the Calculator and Files in English, the
Calculator and the Text Editor in Chinese, and the three apps in Hindi,
the interval reaches above 20 ms: within, not decisively: their starts spread over hundreds of milliseconds
on the loaded host, either way. In Chinese, the apps and the Panel map
62 to 187 MiB of the faces' files and keep 3 to 15 MiB of them resident;
in Hindi, 1 to 2 MiB, 0.6 to 1.1 MiB resident; in English, nothing.

---

## Measured again by the one rule of runs, 2026-12-29

**Why.** Decision 0343 made one rule of every run of a measurement:
atomos-statistics' `BudgetSequence`, the median's confidence sequence at
99 % (`RUNS_CONFIDENCE`), judged as it would have judged the runs one by
one, with at most 45 runs (`MOST_RUNS`). The test's own interval
(`atomos_frametrace::statistics::interval` at 95 % over 20 pairs) left with
it, so the test was moved onto the rule, and its pairs from 20 to 45.

**What changed in the test** (`desktop_session::the_starts_with_the_faces_and_without_measured`,
its code `acceptance::scripts::the_starts_with_the_faces_and_without_measured`):

- **45 starts each way** of each program on each machine (`STARTS` is
  `MOST_RUNS`), 2,430 in all; the cost of a start is the median of the
  paired differences, judged against 20 ms by `BudgetSequence::of_integer_set`
  at the median: *within* where the sequence's upper bound lies below 20 ms,
  *within, not decisively* where only the median does. The test fails where
  the median lies above the bound.
- **An app is started as a launcher starts it:** its unit
  (`app-<id>.service`, `atomos_app_id::app_unit`, the one way an app runs
  since decision 0239) stopped and the app opened by its name on the
  session bus (`Activate`). Restarting
  the unit alone starts the app as the bus's service without a window: the
  first run of this round did so, and its apps' memory (38 to 41 MiB, no
  face mapped in Hindi) was of a program that drew nothing; it is not
  reported.

**Where.** The tree of the faces' block on T3's line (foldtrainx2c,
`d64cbca8bb3`), one machine a locale on a VM of its own, side by side,
2026-12-29 01:31 to 02:43 CET: English on atomos-build21 (0.05 load per
core at the start), Chinese on atomos-build19 (0.39), Hindi on
atomos-build13 (1.10); each test about 59 minutes (3,522 s in English).
One machine a locale is a departure from the test, which measures the three
in one run: at 45 pairs the three take longer than the three hours the
build VMs give one run of a QEMU test, so each run had the test's list of locales cut to
its one by an edit never committed, and the tree restored after the run's
copy. The machines' roots:
718,802,944 bytes in `C.UTF-8` with 571 packages, 725,565,440 and
725,426,176 bytes in `zh_CN.UTF-8` and `hi_IN.UTF-8` with 573. A Chinese run
before these was lost to the eviction of its VM.

**What the faces add to a start**, in milliseconds of the processor (the
wall's for fontconfig): the median of the 45 paired differences, its
sequence's bounds at 99 %, and how it stands against 20 ms. Two of the 27
have 44 pairs: once in each (the Overview in Chinese, run 9; the Switcher in
Hindi, run 28) the main process's memory read nothing five seconds after
the start, the line carried its time alone, and the test takes only whole
lines, so that pair is left out:

| Program | `C.UTF-8` | `zh_CN.UTF-8` | `hi_IN.UTF-8` |
| --- | --- | --- | --- |
| Panel | +4.3 (-12.6 to +16.3), within | +2.7 (-14.8 to +12.5), within | +5.9 (-11.3 to +17.2), within |
| Overview | +2.8 (-23.4 to +9.6), within | +1.2 (-12.3 to +12.5), within (44 pairs) | +0.4 (-4.3 to +7.8), within |
| Switcher | +0.6 (-4.8 to +11.3), within | +2.0 (-7.0 to +13.9), within | +0.1 (-13.1 to +10.1), within (44 pairs) |
| Close dialog | -0.1 (-12.6 to +14.7), within | +4.1 (-4.2 to +13.4), within | +1.2 (-10.9 to +8.9), within |
| Files | -0.9 (-7.7 to +7.6), within | +1.0 (-9.5 to +10.7), within | -1.8 (-8.1 to +7.9), within |
| Text Editor | +0.5 (-21.6 to +19.2), within | -6.0 (-49.1 to +27.1), within, not decisively | +2.3 (-10.2 to +12.4), within |
| Calculator | +3.0 (-18.6 to +20.5), within, not decisively | +13.6 (-30.9 to +40.7), within, not decisively | -0.8 (-8.3 to +12.4), within |
| `fc-match sans`, wall | -0.7 (-0.8 to -0.6), within | -0.7 (-0.8 to -0.5), within | -0.7 (-0.8 to -0.7), within |
| `fc-match --sort`, wall | -0.3 (-0.4 to -0.2), within | -0.3 (-0.5 to -0.2), within | -0.3 (-0.4 to -0.2), within |

**Memory** of the main process five seconds after its start, medians,
KiB, and what of the faces' files it maps and holds resident:

| Program | Locale | Resident, with | without | The faces mapped | resident |
| --- | --- | ---: | ---: | ---: | ---: |
| Panel | `C.UTF-8` | 49,884 | 49,320 | 0 | 0 |
| Panel | `zh_CN.UTF-8` | 53,828 | 50,160 | 63,840 | 3,384 |
| Panel | `hi_IN.UTF-8` | 51,096 | 50,088 | 1,104 | 656 |
| Overview, Switcher, close dialog | each | 39,596 to 40,644 | 39,104 to 40,200 | 0 | 0 |
| Files | `C.UTF-8` | 179,904 | 179,420 | 0 | 0 |
| Files | `zh_CN.UTF-8` | 192,768 | 183,936 | 127,680 | 9,164 |
| Files | `hi_IN.UTF-8` | 182,224 | 187,032 | 2,208 | 1,048 |
| Text Editor | `C.UTF-8` | 184,988 | 184,548 | 0 | 0 |
| Text Editor | `zh_CN.UTF-8` | 201,976 | 191,768 | 191,520 | 14,924 |
| Text Editor | `hi_IN.UTF-8` | 186,996 | 185,732 | 2,208 | 1,096 |
| Calculator | `C.UTF-8` | 194,720 | 194,080 | 0 | 0 |
| Calculator | `zh_CN.UTF-8` | 208,368 | 196,120 | 191,520 | 11,580 |
| Calculator | `hi_IN.UTF-8` | 197,204 | 195,760 | 2,208 | 1,056 |

**Reading.**

- **No median is a red, and the test passes in each session.** Every
  median of the 27 lies between -6.0 and +13.6 ms; 24 of them lie within
  the bound decisively, the whole sequence below 20 ms. With 45 pairs a
  quiet host settles the shell's parts and Files in every session, where
  20 pairs on loaded hosts had left their intervals reaching above it.
- **The apps that stay undecided are the two that spread most:** the
  Calculator (in English and in Chinese) and the Text Editor in Chinese,
  as in every earlier round. The sequence at 99 % is wider than the old
  95 % interval and is the price of judging the runs one by one; their
  medians lie well below the bound.
- **Where the faces are used, they are mapped, not read**, as before: in
  Chinese the apps map 125 to 187 MiB of the faces' files and hold 9 to
  15 MiB resident, the Panel 62 MiB and 3.3 MiB; in Hindi 1 to 2 MiB; in
  English nothing. The Calculator now maps the CJK collection's 187 MiB in
  Chinese, as the Text Editor does.
- **fontconfig's own work** is the same or less with the faces in every
  session, by 0.3 to 0.7 ms.

The sections below are the earlier rounds', with 20 pairs and the 95 %
interval of `atomos_frametrace::statistics`, which left the tree with
decision 0343.

---

## Measured again, the evening of 2026-12-27

**Why.** The coordinator's ruling of 2026-12-27 made the fonts library the
image's one source of Noto: Debian's `fonts-noto-core`, `-mono` and
`-cjk`, which line C's PDF engine had brought onto the desktop, left it,
and four faces for the engine's documents came in -- Noto Serif Hebrew,
Devanagari, Thai and Noto Serif CJK's collection ([the
faces](../desktop/faces.md#the-documents-faces)). The ruling asked for
this measurement again on the tree that does so.

**The same test** (`desktop_session::the_starts_with_the_faces_and_without_measured`,
method below, unchanged), on the block fontfaces's staged tree of its fix
round 3 on the train's pin `e7cd0057ba`. "Without the faces" is the image
without anything of `/usr/share/fonts/noto` -- the documents' faces as
well -- as before. Three complete runs, on three Azure Spot VMs of 64
cores, 1.4 to 2.6 load per core at the start: run 1 on atomos-build20
(15:44 to 17:05 CET), runs 2 and 3 on atomos-build16 and atomos-build11
(19:42 to 21:10, side by side). Two more runs were lost to evictions of
their VMs after their English part, whose results agree with these. The
test's machines' roots: 683,466,752 bytes in `C.UTF-8` with 571 packages,
689,938,432 and 689,782,784 bytes in `zh_CN.UTF-8` and `hi_IN.UTF-8` with
573.

**The medians** of the 20 paired differences, run 1; run 2; run 3, in
milliseconds of the processor (the wall's for fontconfig); **bold**: above
the bound of 20 ms by the median, every one of them *not decisively*, its
interval reaching below the bound:

| Program | `C.UTF-8` | `zh_CN.UTF-8` | `hi_IN.UTF-8` |
| --- | --- | --- | --- |
| Panel | -7.0; -7.4; -9.5 | -3.1; +6.2; +2.5 | -3.4; -0.5; +4.2 |
| Overview | -10.1; -6.3; -19.7 | +0.8; -0.3; +6.9 | +0.4; +6.1; +11.6 |
| Switcher | -9.5; -4.2; +0.7 | -11.3; -8.4; -7.6 | +3.4; -3.6; -4.8 |
| Close dialog | -2.3; +1.7; -4.6 | -12.6; +7.2; -10.5 | -0.5; +0.9; -0.2 |
| Files | +3.6; 0.0; +4.9 | **+34.5**; +2.2; +19.6 | +1.3; +11.5; -3.5 |
| Text Editor | +19.0; +2.6; -41.3 | -8.6; **+35.2**; **+25.8** | +5.0; **+36.3**; 0.0 |
| Calculator | +6.8; **+29.5**; -20.0 | -10.3; **+23.8**; **+54.7** | +14.2; -11.1; +6.5 |
| `fc-match sans`, wall | -0.7; -0.7; +0.3 | -0.7; -1.7; -2.0 | -0.7; -1.0; -0.7 |
| `fc-match --sort`, wall | -0.9; -0.2; +0.5 | -0.4; -0.6; 0.0 | -0.3; -0.5; -0.3 |

The test fails in each run, where a median is above the bound: run 1 by
Files in Chinese (+34.5 ms, 95 % between +11.2 and +59.1); run 2 by the
Calculator in English and in Chinese and the Text Editor in Chinese and
in Hindi; run 3 by the Calculator and the Text Editor in Chinese. Its
memory figures are those of the morning's within a few hundred KiB, and
so is what the programs map of the faces: Files and the Calculator in
Chinese map 127,680 KiB (the screen's CJK collection, four times), the
Text Editor 191,520 KiB; nothing of the documents' faces is mapped by
any program in any session.

**The documents' faces alone** (an A/B of the same test on a copy of the
tree, run once on atomos-build18 at 3.0 load per core, 20:56 to 21:24):
on a machine in `zh_CN.UTF-8`, "without" the image's configuration with
the four documents' faces rejected and everything else as it is. Every
median is within the bound: Panel +9.7, Overview -7.2, Switcher +9.1,
close dialog +9.0, Files +6.7 (-33.8 to +28.3), Text Editor -16.9,
Calculator -7.3, `fc-match` 0.0 and its sort -0.8 ms. The faces the ruling
added are not what moves the Chinese apps.

**Reading.**

- **The shell's parts and fontconfig hold the bound** in every session of
  every run, by their medians, and fontconfig's own work is the same or
  less with the faces.
- **The apps do not resolve to 20 ms on these hosts.** In English, where
  no app maps a byte of the faces, the Calculator's median is +6.8, +29.5
  and -20.0 ms in the three runs (and -52.9 in a lost run's English part),
  the Text Editor's +19.0, +2.6 and -41.3: a swing of about 50 ms that is
  the hosts', not the faces'. Against it, the apps' medians in Chinese
  are positive in seven of nine, -10.3 to +54.7 ms; the morning's run
  had all three below zero (-7.7, -4.8, -1.1).
- **Files in Chinese** is the one start whose interval lay wholly above
  zero twice (runs 1 and 3); in run 2 it is +2.2 ms. What settles it is
  four times the pairs, as the morning's reading said: the same test on a
  copy of the tree with 80 pairs a program and the Chinese machine alone
  (atomos-build16, 1.75 load per core at the start, 2026-12-27 22:03 to
  23:58, 100 minutes):

  | Program | Median of 80 pairs, ms | 95 % | Against 20 ms |
  | --- | ---: | --- | --- |
  | Panel | +2.0 | -3.6 to +9.2 | within |
  | Overview | +2.3 | -7.8 to +8.7 | within |
  | Switcher | +1.7 | -6.1 to +5.1 | within |
  | Close dialog | -1.0 | -6.0 to +5.5 | within |
  | Files | +9.1 | +1.9 to +14.1 | within |
  | Text Editor | +7.5 | -26.6 to +41.2 | within, not decisively |
  | Calculator | +15.3 | -8.4 to +57.1 | within, not decisively |
  | `fc-match sans`, wall | -1.6 | -2.1 to -0.5 | within |
  | `fc-match --sort`, wall | -0.4 | -1.3 to +0.2 | within |

  Drawing Files's first Chinese labels in the CJK collection rather than
  as boxes costs it some 9 ms, decisively below the bound; the Text
  Editor's and the Calculator's starts still spread too widely for 80
  pairs to place them either side of it, their medians below it. The test
  passes with them. Its pair count stays 20, which fits the three
  sessions' runs in about 80 minutes; a question of 20 ms about an app is
  asked with more pairs, as here.
- **Not measured again:** the first frame's wall time, which the machine
  says nowhere; the kiosk's size (its faces did not change).

The sections below are the morning's measurement.

## Method

The desktop test's image and machine, built three times on atomos-build2
(Azure Spot, 64 cores, 1.5 load per core at the start) from this
block's tree, each with the machine's locale set: `C.UTF-8` (atomos's own,
whose English the image drew before the faces), `zh_CN.UTF-8` (Simplified
Chinese, whose text opens the CJK collection, the largest face) and
`hi_IN.UTF-8` (Hindi, an Indic script). The machine's locale is every
service's and her session's: atomos writes one, in `/etc/locale.conf`, and
GTK's Pango takes the language it asks fontconfig for from the program's
locale alone -- under `C.UTF-8` it asks for `c` whatever `LANGUAGE` says
(fontconfig's debug output, Pango 1.56), so a session variable cannot stand
in for it. The test is `desktop_session::the_starts_with_the_faces_and_without_measured`
(`--ignored`), its code `acceptance::scripts::the_starts_with_the_faces_and_without_measured`;
2026-12-27, 04:15 to 05:44 CET.

- **Without the faces, on the same boot:** fontconfig's configuration as the
  image had it before the module -- every font directory but
  `/usr/share/fonts/noto`, every file of `/etc/fonts/conf.d` but the order
  -- written under `/etc/fonts/atomos-test/before` and named by
  `FONTCONFIG_FILE`, set in the service manager's environment (the system's
  for the shell's parts, hers for the apps) for every second start. The two
  ways are taken in turn, so that both meet the machine's same moments; the
  image's font cache serves both, as it holds every directory.
- **A start's processor time:** the unit restarted and its control group's
  `usage_usec` read five seconds later, as measurement 0359 reads it; its
  main process's `Rss` and `Pss` from `smaps_rollup` then, and what it maps
  of `/usr/share/fonts/noto` from `smaps`.
- **fontconfig alone:** `fc-match sans`, and `fc-match --sort` of the
  interface's face in the locale's language -- every face sorted, as Pango
  sorts them for a fontset -- as `ada`, with an empty cache directory of
  their own each time, by the wall's clock.
- **20 starts each way** of each program on each machine, 1,080 in all.
- **The cost of a start** is the median of its 20 **paired differences**
  -- each run's start with the faces less the start without them, taken one
  after the other, so that the machine's drift between runs is no part of
  one -- with its distribution-free 95 % interval
  (`atomos_frametrace::statistics::interval`, the order statistic every
  desktop measure is said in), stated against the 20 ms bound by
  `Estimate::against`: *within* where the interval lies below it, *within,
  not decisively* where only the median does. The test fails where a
  median is above the bound.
- **The size:** the root (`image.root.raw`) as `say_what_was_built` prints
  it, against the same test's image built on 2026-12-26 from trees without
  the module: laptopround8's run r10 (629,563,392 bytes, 18:33) and QA's
  effect run of `bb29787326` (630,386,688 bytes, 18:23), each with the same
  574 packages. The machines in `zh_CN.UTF-8` and `hi_IN.UTF-8` carry two
  more, the `locales` package that compiles their locale and its
  dependency, and their roots are 660,774,912 and 660,615,168 bytes.

## Results

What the faces add to a start, in milliseconds of the processor (the
wall's for fontconfig): the median of 20 paired differences, its 95 %
interval, and how it stands against 20 ms:

| Program | `C.UTF-8` | `zh_CN.UTF-8` | `hi_IN.UTF-8` |
| --- | --- | --- | --- |
| Panel | +7.7 (-0.2 to +20.3), within, not decisively | -11.2 (-20.1 to +7.5), within | -15.6 (-30.4 to +8.9), within |
| Overview | -20.5 (-41.5 to -0.2), within | -6.8 (-24.1 to +16.9), within | -1.0 (-20.8 to +20.0), within, not decisively |
| Switcher | -7.5 (-19.6 to +17.9), within | -5.0 (-26.5 to +25.4), within, not decisively | -9.0 (-24.5 to +3.7), within |
| Close dialog | -1.6 (-17.2 to +16.5), within | -11.1 (-18.0 to +14.7), within | +0.4 (-16.3 to +14.2), within |
| Files | +14.5 (-14.9 to +42.2), within, not decisively | -7.7 (-29.7 to +9.4), within | +5.5 (-10.0 to +28.4), within, not decisively |
| Text Editor | +3.0 (-5.4 to +15.2), within | -4.8 (-126.6 to +80.4), within, not decisively | +9.4 (-24.3 to +61.4), within, not decisively |
| Calculator | +15.0 (-51.3 to +48.8), within, not decisively | -1.1 (-38.4 to +30.5), within, not decisively | -15.4 (-60.5 to +87.7), within, not decisively |
| `fc-match sans`, wall | -0.8 (-0.8 to -0.7), within | -2.2 (-3.1 to +0.7), within | -0.9 (-1.6 to -0.6), within |
| `fc-match --sort`, wall | -0.5 (-0.6 to -0.5), within | -1.9 (-3.1 to +0.2), within | -0.6 (-0.7 to -0.3), within |

Memory of the main process five seconds after its start, medians, KiB, and
what of the faces' files it maps and holds resident with them:

| Program | Locale | Resident, with | without | Proportional, with | without | The faces mapped | resident |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Panel | `C.UTF-8` | 49,124 | 48,496 | 13,045 | 12,986 | 0 | 0 |
| Panel | `zh_CN.UTF-8` | 53,200 | 49,716 | 13,332 | 13,243 | 63,840 | 3,308 |
| Panel | `hi_IN.UTF-8` | 50,416 | 49,636 | 13,186 | 13,233 | 1,104 | 652 |
| Overview | `C.UTF-8` | 39,060 | 38,824 | 10,117 | 10,173 | 0 | 0 |
| Overview | `zh_CN.UTF-8` | 39,956 | 39,384 | 10,297 | 10,255 | 0 | 0 |
| Overview | `hi_IN.UTF-8` | 39,592 | 39,372 | 10,156 | 10,238 | 0 | 0 |
| Switcher | `C.UTF-8` | 38,864 | 38,440 | 10,078 | 10,094 | 0 | 0 |
| Switcher | `zh_CN.UTF-8` | 39,196 | 38,932 | 10,098 | 10,115 | 0 | 0 |
| Switcher | `hi_IN.UTF-8` | 39,160 | 38,836 | 10,109 | 10,166 | 0 | 0 |
| Close dialog | `C.UTF-8` | 38,836 | 38,416 | 10,106 | 10,086 | 0 | 0 |
| Close dialog | `zh_CN.UTF-8` | 39,352 | 38,892 | 10,142 | 10,123 | 0 | 0 |
| Close dialog | `hi_IN.UTF-8` | 39,048 | 38,756 | 10,069 | 10,116 | 0 | 0 |
| Files | `C.UTF-8` | 178,272 | 177,912 | 84,751 | 84,819 | 0 | 0 |
| Files | `zh_CN.UTF-8` | 187,448 | 178,880 | 85,938 | 84,718 | 127,680 | 8,016 |
| Files | `hi_IN.UTF-8` | 179,980 | 177,920 | 84,835 | 84,310 | 2,208 | 1,092 |
| Text Editor | `C.UTF-8` | 185,648 | 185,564 | 90,595 | 90,806 | 0 | 0 |
| Text Editor | `zh_CN.UTF-8` | 202,964 | 192,584 | 94,391 | 97,167 | 191,520 | 15,700 |
| Text Editor | `hi_IN.UTF-8` | 188,064 | 186,888 | 91,654 | 91,777 | 2,208 | 1,040 |
| Calculator | `C.UTF-8` | 194,352 | 193,996 | 99,659 | 99,818 | 0 | 0 |
| Calculator | `zh_CN.UTF-8` | 203,864 | 196,016 | 101,860 | 100,585 | 127,680 | 6,896 |
| Calculator | `hi_IN.UTF-8` | 196,612 | 194,640 | 99,866 | 99,644 | 2,208 | 1,096 |

## Reading

- **No median is a red.** Every median of the 27 is below 20 ms, the
  largest +15.0 ms (the Calculator in English); 20 lie below zero.
  fontconfig's own work is the same or less with the faces in every
  locale, by 0.5 to 2.2 ms: its sort of every face, which Pango asks for a
  fontset, costs no more over the 231 faces it lists with them.
- **Where the interval reaches above the bound,** the app's starts spread
  widely, either way: the Calculator's in English fall in two groups, near
  450 and near 850 ms, with the faces and without; the Text Editor's in
  Chinese range from 561 to 1,104 ms; Files's in English from 170 to
  309 ms. A pair's difference then swings by hundreds of milliseconds, so
  20 pairs on a loaded host leave an interval of ±15 to ±100 ms around a
  median near zero. The shell's parts' starts do not split: their intervals reach at
  most 5.4 ms above the bound (the Switcher in Chinese, to +25.4 ms), and
  fontconfig's lie within it. Resolving the apps to 20 ms needs a
  quiet host or about four times the pairs; nothing in these 1,080 starts
  points to a cost of the faces.
- **Where the faces are used, they are mapped, not read.** In Chinese, the
  Panel maps 62 MiB of the faces' files and the apps 125 to 187 MiB; each
  holds 3 to 15 MiB of them resident, pages of the page cache that the
  processes share, and the apps' resident sizes grow by 7.7 to 10.1 MiB.
  Their proportional sizes move by -2.7 to +1.2 MiB. In Hindi, 1 to 2 MiB
  is mapped and 0.6 to 1.1 MiB held.
  In English nothing of the faces is mapped. The Overview, the Switcher
  and the close dialog map none in any locale.
- **No cache at a login:** the desktop's QEMU test
  (`a_desktop_draws_every_catalogue_and_every_script_with_its_faces`) runs
  `a_first_start_builds_no_font_cache` and
  `the_parts_draw_with_the_image_s_font_cache_alone` on the image with the
  faces: both hold.
- **Not measured:** a first frame's wall time, which the machine says
  nowhere (as 0359). The laptop example's image is measured in
  [0159](0159-the-size-of-a-desktop-image.md): 977.2 MB delivered against
  951.3 MB without the faces (+2.7 %); a kiosk's of one program in
  [kiosk](../modules/kiosk.md#measured): +25.6 MB, +8.4 %.

## The first measurement, 2026-12-26

The same programs, in an English session only, on atomos-build3, three
runs of ten starts each way (19:57, 20:18 and 20:34 CET; the first two
without the sorted timing); medians of each way's starts, not of pairs.
It found no start slower beyond its spread, and the Calculator's median
45.8 ms higher inside a spread of 399 to 1,078 ms -- the two groups of
starts above, which the paired measurement of 2026-12-27 resolves to
+15.0 ms (-51.3 to +48.8). The review of the block asked for the starts
where the faces are used, and against the bound: the measurement above.

### Its results

Processor time of a start in milliseconds, medians of 30 starts (fc-match:
of 30; its sorted form: of 10), and the probability that a start with the
faces took longer than one without (0.5: no difference):

| Program (starts each way) | With: median | least | most | Without: median | least | most | Difference | P(longer) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Panel (30) | 98.8 | 64.4 | 183.0 | 102.4 | 62.9 | 155.1 | -3.7 | 0.48 |
| Overview (30) | 98.8 | 55.0 | 149.4 | 97.5 | 52.0 | 155.9 | +1.3 | 0.53 |
| Switcher (30) | 79.0 | 38.8 | 137.3 | 84.0 | 33.0 | 141.1 | -5.0 | 0.47 |
| Close dialog (30) | 78.7 | 37.8 | 113.0 | 77.5 | 42.5 | 145.1 | +1.3 | 0.45 |
| Files (30) | 279.4 | 166.1 | 404.9 | 277.1 | 170.7 | 358.0 | +2.3 | 0.55 |
| Text Editor (30) | 627.4 | 423.6 | 910.7 | 617.0 | 418.9 | 853.0 | +10.4 | 0.50 |
| Calculator (30) | 690.6 | 398.7 | 1,078.2 | 644.7 | 402.8 | 953.0 | +45.8 | 0.54 |
| `fc-match sans`, wall (30) | 8.3 | 6.8 | 12.8 | 10.3 | 7.3 | 19.6 | -1.9 | 0.30 |
| `fc-match --sort`, wall (10) | 7.7 | 7.0 | 11.0 | 8.7 | 7.7 | 10.8 | -1.0 | 0.14 |

Memory of the main process five seconds after its start, medians, KiB:

| Program | Resident, with | without | Proportional, with | without | The faces mapped, with |
| --- | ---: | ---: | ---: | ---: | ---: |
| Panel | 49,196 | 48,880 | 13,106 | 13,145 | 0 |
| Overview | 39,146 | 38,908 | 10,168 | 10,193 | 0 |
| Switcher | 38,878 | 38,462 | 10,076 | 10,094 | 0 |
| Close dialog | 38,776 | 38,400 | 10,085 | 10,112 | 0 |
| Files | 178,210 | 177,782 | 84,640 | 84,726 | 0 |
| Text Editor | 185,758 | 185,476 | 91,141 | 91,042 | 0 |
| Calculator | 194,290 | 193,698 | 100,197 | 99,599 | 0 |

### Its reading

- **The size:** 24.7 MB against the first build, 23.9 MB against the
  second -- the 21 faces' 47.2 MB compressed by the root's squashfs, and
  fontconfig's cache grown by their patterns, each variable file's named
  instances among them. The study (uifontcoverage) estimated 22.95 MB without
  emoji.
- **The starts:** the faces are never opened by a program whose text needs
  none of them -- every process maps 0 KiB of them -- so what they can add
  to a start is fontconfig's: a larger cache, mapped, and more patterns to
  sort. `fc-match --sort`, the sort Pango asks for a fontset, takes no
  longer over the 231 faces fontconfig lists with them than over the
  image's faces before them; the
  medians of six programs move by -5.0 to +10.4 ms, each well inside its
  spread. The Calculator's 45.8 ms is the gap between two medians of a
  spread of 400 to 1,080 ms whose starts fall in two groups, near 450 and
  near 850 ms, each way: the probability that its start with the faces is
  the longer of a pair is 0.54. No start is slower by the faces, so none
  is a red; a start of the Calculator is no measure of them (as 0359 found
  of an app's single start).
- **No cache at a login:** the desktop's QEMU test
  (`a_desktop_draws_every_catalogue_and_every_script_with_its_faces`) runs
  `a_first_start_builds_no_font_cache` and
  `the_parts_draw_with_the_image_s_font_cache_alone` on the image with the
  faces: both hold.
- **Not measured:** a first frame's wall time, which the machine says
  nowhere (as 0359); the size of the release's laptop image, which the next
  release's record states.

## Raw lines

Every start a line that begins `MEASURED faces`, its machine's locale next,
in the lane's logs kept beside the repository, not in it: of 2026-12-29,
`faces45-c-d64cbca8bb3.log`, `faces45-zh-d64cbca8bb3.log` and
`faces45-hi-d64cbca8bb3.log`; of 2026-12-27,
`fontfaces-fix1-measure4.log`; of 2026-12-26, `fontfaces-measure1.log`,
`fontfaces-measure2.log` and `fontfaces-measure3.log`.

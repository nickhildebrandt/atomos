# 0438 -- The starts and the image with the faces and without

**Date:** 2026-12-27
**Question:** What do the faces of every script and colour emoji (the
fonts module; the owner, 2026-12-26 17:02, D-20261226-1702) cost a desktop
image -- its root's size, the start of the shell's parts and of three apps,
their memory -- where they are used as well as where they are not: in a
person's session in English, in Simplified Chinese and in Hindi? Is any
start slower by more than 20 ms, or a font cache built at a login (the
brief's reds)?
**Answer:** **No program's start costs more than 20 ms by the faces in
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
(`--ignored`), its code `acceptance::faces::the_starts_with_the_faces_and_without_measured`;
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
in the lane's logs kept beside the repository, not in it: of 2026-12-27,
`fontfaces-fix1-measure4.log`; of 2026-12-26, `fontfaces-measure1.log`,
`fontfaces-measure2.log` and `fontfaces-measure3.log`.

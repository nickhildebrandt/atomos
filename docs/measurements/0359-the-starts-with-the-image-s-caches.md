# 0359 -- The starts with the image's caches and without

**Date:** 2026-12-24
**Question:** What do the image's caches, built last over the finished
tree (CONTRIBUTING §15.18, Q-664, roadmap M22.390), change in the start of
the shell's three parts and of three apps, each started at least twenty
times?
**Answer:** **The parts start with a sixth less processor time; fontconfig
alone starts in three quarters of the time, and an app's first start of a
session in three fifths to a third of it.** The panel's median start fell
from 146.9 to 118.9 ms, the overview's from 125.0 to 105.5 ms, the switcher's from
209.2 to 178.0 ms; `fc-match` where it can write no cache, as the parts
start, from a median of 13.1 to 10.1 ms. The apps' later starts are alike
both ways: an app writes a font cache of its own into her home at its first
start without the image's, and reads it from then on.

---

## Method

The desktop test's image and machine (`a_desktop_machine`), booted twice
side by side on one build VM (atomos-build19) at the same time, so that
both met the same load: once built from this block's tree, once from the
same tree without the cache stage (the commit before it, `9550674feb`, with
the measurement's code alone added). The test is
`desktop_session::the_starts_of_the_shell_s_parts_and_three_apps_measured`
(`--ignored`), the code `acceptance::caches::the_starts_measured`.

- **A start's processor time:** the unit started again
  (`systemctl restart`, the parts as system units of her session, the apps
  by her service manager), and its control group's `usage_usec`
  (`cpu.stat`) read five seconds later: every process and thread of the
  unit, from its start, a fresh group each time (read as each restart
  returned: 35 to 72 ms, the fork and what ran before the restart
  returned, counted in). Five seconds hold the start and its first frames
  and whatever the program does idle until then, alike both ways.
- **The apps:** Files, the Text Editor and the Calculator; her
  `$XDG_CACHE_HOME/fontconfig` taken out before each app's first start, so
  that its first is a first of her session.
- **fontconfig alone:** `fc-match sans` as `ada`, an empty cache directory
  of its own each time (`XDG_CACHE_HOME`), by the wall's clock.
- Twenty starts of each, one after another.

## Results

Processor time of a start, in milliseconds:

| Program | Without: first | median | least | most | With: first | median | least | most |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Panel | 145.2 | 146.9 | 130.0 | 184.0 | 114.1 | 118.9 | 105.4 | 144.9 |
| Overview | 121.6 | 125.0 | 108.8 | 217.5 | 96.7 | 105.5 | 96.7 | 141.6 |
| Switcher | 238.4 | 209.2 | 158.5 | 316.9 | 161.5 | 178.0 | 99.1 | 210.5 |
| Files | 332.1 | 365.8 | 244.6 | 529.0 | 446.8 | 409.5 | 213.5 | 458.5 |
| Text Editor | 456.0 | 393.4 | 252.3 | 506.5 | 273.5 | 399.9 | 234.5 | 466.9 |
| Calculator | 773.1 | 387.7 | 254.5 | 773.1 | 261.8 | 377.3 | 229.0 | 460.5 |

`fc-match` where it can write no cache, wall time in milliseconds: without
the image's caches the first 29.3, the median 13.1, the least 10.3, the
most 29.3; with them 10.8, 10.1, 7.3 and 10.9.

## Reading

- **The parts** can write no cache (the coordinator's ruling of 2026-12-24
  on review finding 4), so without the image's each scanned every font
  directory at every start, and looked its icons up in the themes'
  directories: 28, 20 and 31 ms of their medians, 15 to 19 %, and their
  spread narrows by the same.
- **The apps' medians** do not differ beyond their spread: without the
  image's cache an app writes its own into her home at its first start
  and reads it from then on. Their first starts differ where the first is
  the session's first: the Text Editor's 456.0 against 273.5 ms, the
  Calculator's 773.1 against 261.8 ms. Files, the first app measured, read
  447 ms with the caches against 332 ms without at its first start, within
  its own spread of 214 to 459 ms: one start of an app is no measure of
  the caches.
- **Not measured:** the wall time from an app's start to its first frame,
  which the machine says nowhere -- the compositor says a first frame of
  the kiosk's program alone.

## Raw lines

The runs' output, every start a line that begins `MEASURED 0359`, is in
the lane's logs of 2026-12-24 (`measure-before.log`, `measure-after.log`),
kept beside the repository, not in it.

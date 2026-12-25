# 0388 -- The contrast of the desktop's reference pictures

**Date:** 2026-12-25
**Question:** What contrast do the desktop's windows show, as WCAG 2.2
counts it, in every reference picture the window tests hold them to --
light, dark and high contrast? Q-644 (decided 2026-12-22) asks for the
ratios as a measurement, never a gate, so that a shortfall is seen and
decided while Adwaita's colours stay (the desktop rulebook's R11.6 and
R11.7; roadmap M0.426).
**Answer:** **936 of 6,887 regions fall short of the ratio WCAG asks of
them (13.6 %), 814 of them in the light style.** Most shortfalls lie between
3 and 4.5 (501): Adwaita's dimmed text -- a subtitle, a column's heading, a
placeholder -- at 3.1 to 3.3:1 on white, and white words on the accent's blue
`#3584e4` at 3.77:1, a suggested action's label, which is bold but at 11
points not large. Large text falls short 5 times in 195, controls 132 times
in 3,091. The 202 regions below 1.5:1 were not examined one by one: they
are where the method is weakest (below). 14 of the targets' 263 reference
pictures gave no row (below): the compositor's five, four drawn on a
transparent background, and five whose cause is not established.
**Consequence:** none for the gates (Q-644). The shortfalls are Adwaita's
own colours, which R11.6 keeps; each is a question of the desktop's style
to decide, not of an app's code. The record is made again in every CI run,
in `atomos-pictures/contrast/`, so a change of the colours shows in the
next run's numbers.

## Setup

- **The input:** develop `46b25c9926` with the pseudolocale block staged
  (its `atomos_desktop_testkit::contrast`); every window test target that
  holds a reference picture, 21 of them: the window target of each of the
  15 apps (`archive-manager`, `calculator`, `camera`, `clocks`, `console`,
  `document-scanner`, `files`, `greeter`, `polkit-agent`, `shell`,
  `sound-recorder`, `system-monitor`, `system-settings`, `text-editor`,
  `weather`), the compositor's `windows`, and the desktop kit's `kit`,
  `location`, `operations`, `patterns` and `sidebar`. The targets hold
  263 reference pictures; 139 tests gave rows for 249 of them.
- **The pictures not measured,** 14, each compared and found the same in
  the run:
  - the compositor's five (`atomos-compositor/tests/golden/windows/`:
    `cascade`, `halves`, `overview`, `overview-highlighted`, `strip`): the
    compositor's own capture, a texture `picture::rendered` does not draw
    (`windows.rs` compares a `MemoryTexture`), so no region is noted;
  - four drawn on a transparent background, whose regions hold no opaque
    pixel to measure: the shell's `panel-quick-settings` (4 % of its
    pixels opaque), the weather's `mirrored/range` (14 %), `parts` (4 %)
    and `results` (0 %);
  - five drawn opaque, for which the run wrote no row and whose cause is
    not established here: the calculator's `keypad-hidden/narrowest`, the
    shell's `quick-settings`, `quick-settings-power` and
    `quick-settings-desktop`, and the weather's `mirrored/hourly` (whose
    forecast the app draws itself, not in labels; roadmap M0.426 carries
    the question).
- **The hardware:** atomos-build13, an Azure virtual machine, 64 processors
  of an AMD EPYC 9V45; the pictures are drawn by GTK's Cairo renderer, in
  software, so the pixels do not depend on the machine.
- **The software:** GTK 4.18 and libadwaita 1.7 of Debian 13 (gtk4-rs
  0.11.5, libadwaita-rs 0.9.2), headless Weston, the fonts `DejaVu Sans`
  and `DejaVu Sans Bold`.

## Method

A picture `atomos_desktop_testkit::picture::rendered` draws is noted with
its regions, read from its accessibility tree: each label that shows a
text and is sensitive, and each sensitive control
(`accessibility::CONTROLS`), with its bounds in the picture. When the
comparison finds the picture the same as its reference, the reference
picture is measured in each region:

- its background is the colour most of its opaque pixels have;
- its text's colour, or a control's content's, is the colour at least 3
  pixels have that contrasts most with the background: antialiasing blends
  a glyph's edge into the background, and the core of a stem has the colour
  it is drawn in;
- a control's boundary is its background against the colour most of the
  2 pixels around it have.

A label is held to 4.5:1 (1.4.3), or 3:1 where its style's font is 18
points or 14 points bold (a label whose markup may size it otherwise is
held to 4.5:1); a control's content to 3:1 (1.4.11). An inactive widget is
asked nothing (both criteria's exception).

Where the method is weak: a glyph whose stems are narrower than a pixel
never reaches its colour, so a thin or small text measures lower than its
colour, never higher (a `.` or `%` on a calculator's key); a region that
another widget covers, or a label drawn faded by its opacity, is measured
as drawn; a control whose content is an image of several colours is
measured by its most contrasting one. A boundary of 1.00 is a flat
control's, which 1.4.11 does not ask for where its content identifies it.

## Commands

On the build VM, in the block's tree (`vm-run.sh`), each target in a cargo
call of its own:

```sh
R=$PWD/target/atomos-contrast-run
ATOMOS_CI_RUN=$R cargo test --locked -p atomos-<app> --test window
ATOMOS_CI_RUN=$R cargo test --locked -p atomos-compositor --test windows
ATOMOS_CI_RUN=$R cargo test --locked -p atomos-desktop-kit --test kit   # and location, operations, patterns, sidebar
```

The record is `$R/atomos-pictures/contrast/<process>.tsv`, one row a
region: `reference test style kind widget text bounds foreground background
ratio required surrounding boundary`. A region measured twice -- a picture
compared by two tests -- is counted once, by its reference, kind, widget,
text and bounds. The run's record is not committed: it is 20 files of
1.6 MB together, and each CI run writes it anew.

## Results

Per crate and style (`below`: regions under the ratio asked of them;
`lowest`: the lowest ratio):

| crate | style | pictures | regions | below | lowest |
| --- | --- | --- | --- | --- | --- |
| archive-manager | dark | 1 | 34 | 3 | 3.76 |
| archive-manager | high contrast | 1 | 34 | 3 | 3.68 |
| archive-manager | light | 19 | 724 | 107 | 1.31 |
| calculator | dark | 1 | 59 | 6 | 1.08 |
| calculator | high contrast | 1 | 61 | 8 | 1.01 |
| calculator | light | 15 | 1144 | 116 | 1.03 |
| camera | dark | 6 | 66 | 0 | 3.13 |
| clocks | dark | 1 | 23 | 0 | 4.88 |
| clocks | high contrast | 1 | 23 | 0 | 5.01 |
| clocks | light | 33 | 818 | 81 | 1.02 |
| console | dark | 1 | 8 | 0 | 13.52 |
| console | light | 6 | 76 | 3 | 1.35 |
| desktop-kit | dark | 4 | 48 | 2 | 1.36 |
| desktop-kit | high contrast | 4 | 48 | 1 | 1.20 |
| desktop-kit | light | 15 | 158 | 12 | 1.20 |
| document-scanner | dark | 2 | 33 | 4 | 1.07 |
| document-scanner | high contrast | 2 | 35 | 2 | 3.77 |
| document-scanner | light | 12 | 225 | 22 | 1.16 |
| files | dark | 1 | 27 | 0 | 8.21 |
| files | high contrast | 1 | 27 | 0 | 4.59 |
| files | light | 6 | 192 | 44 | 2.22 |
| greeter | dark | 5 | 50 | 2 | 4.25 |
| polkit-agent | light | 6 | 54 | 7 | 3.11 |
| shell | dark | 11 | 229 | 75 | 1.02 |
| sound-recorder | dark | 1 | 25 | 1 | 3.77 |
| sound-recorder | high contrast | 1 | 25 | 1 | 3.77 |
| sound-recorder | light | 12 | 193 | 23 | 1.27 |
| system-monitor | dark | 1 | 41 | 0 | 3.28 |
| system-monitor | high contrast | 1 | 41 | 4 | 2.54 |
| system-monitor | light | 24 | 1063 | 230 | 1.03 |
| system-settings | dark | 1 | 22 | 0 | 4.88 |
| system-settings | high contrast | 1 | 22 | 0 | 8.82 |
| system-settings | light | 16 | 338 | 37 | 1.31 |
| text-editor | dark | 1 | 14 | 0 | 4.97 |
| text-editor | high contrast | 1 | 27 | 5 | 1.12 |
| text-editor | light | 10 | 164 | 13 | 2.83 |
| weather | dark | 3 | 110 | 3 | 3.77 |
| weather | high contrast | 3 | 110 | 2 | 3.77 |
| weather | light | 18 | 496 | 119 | 1.20 |

Per style and kind:

| style | kind | regions | below |
| --- | --- | --- | --- |
| dark | control | 338 | 5 |
| dark | large text | 19 | 0 |
| dark | text | 432 | 91 |
| high contrast | control | 215 | 11 |
| high contrast | large text | 8 | 0 |
| high contrast | text | 230 | 15 |
| light | control | 2538 | 116 |
| light | large text | 168 | 5 |
| light | text | 2939 | 693 |

The shortfalls by how far they fall: 501 between 3 and 4.5, 203 between 2
and 3, 30 between 1.5 and 2, 202 below 1.5 (100 controls, 98 texts, 4 large
texts).

The colours most regions fall short with (light unless said):

| style | kind | foreground | background | ratio | regions | for example |
| --- | --- | --- | --- | --- | --- | --- |
| light | text | `#8f8f91` | `#ffffff` | 3.23 | 102 | files: a date "1 Mar 2024"; weather: `title` "UV Index"; clocks: `subtitle_label` "1 hour behind" |
| light | text | `#aeaeaf` | `#ffffff` | 2.22 | 77 | system monitor, archive manager: a column's heading "Name" |
| light | text | `#909092` | `#ffffff` | 3.19 | 45 | weather: `title` "Sunrise"; clocks: `empty_title` "Name" |
| light | text | `#ffffff` | `#3584e4` | 3.77 | 44 | calculator: "="; document scanner: "Scan"; clocks: "Add" |
| light | control | `#fafafb` | `#e6e6e7` | 1.20 | 39 | calculator: `calc_percentage_button`, `calc_numeric_point_button` |
| light | text | `#8c8c8f` | `#fafafb` | 3.21 | 37 | system monitor: "Total Received"; weather: `source_label` |
| light | text | `#7f7f82` | `#ffffff` | 3.99 | 36 | system monitor: a dash, its texts all outside ASCII |
| light | text | `#79797b` | `#d8d8d9` | 3.05 | 36 | system monitor: "Total Received", "Total Sent" |
| dark | text | `#9a9a9c` | `#464649` | 3.35 | 30 | shell: the calendar's "02", "03", "09" |
| light | text | `#969697` | `#dcdcdc` | 2.15 | 26 | archive manager: a column's heading "Type", "Name" |
| light | text | `#99999b` | `#ffffff` | 2.84 | 23 | weather: `title` "Pressure"; archive manager: `empty_title` "File" |
| light | text | `#e1e1e2` | `#e6e6e7` | 1.05 | 23 | calculator: "x", "xy" |
| dark | text | `#a3a3a4` | `#464649` | 3.73 | 21 | shell: the calendar's "01", "02", "03" |
| light | text | `#929294` | `#ffffff` | 3.11 | 18 | weather: `title` "Wind"; sound recorder: `date` "3 days ago" |
| light | text | `#979799` | `#ffffff` | 2.92 | 17 | weather: `title` "Humidity"; system settings: `subtitle` "Disabled" |
| light | text | `#ae7b03` | `#ffffff` | 3.73 | 16 | weather: `high_label`, a temperature |
| light | text | `#919193` | `#ffffff` | 3.15 | 14 | clocks: `subtitle_label` "Current timezone" |
| light | control | `#c3c3c4` | `#e1e1e1` | 1.35 | 13 | system monitor, clocks, archive manager: a switch |
| light | control | `#e1e1e1` | `#ffffff` | 1.31 | 12 | archive manager: `pattern_check`, `all_check` |

`#8f8f91` on white is Adwaita's dimmed text, worked out: its foreground,
`rgb(0 0 6 / 80%)`, over white is 51, and `.dim-label`'s opacity of 0.55
puts that at 0.55 x 51 + 0.45 x 255 = 142.8, `#8f`. The other greys on
white, `#909092` to `#aeaeaf`, are not worked out: they may be the same
colour measured through stems too thin for their core to reach it (the
weather's `title` measures `#8f8f91` in one picture and `#99999b` in
another), or other colours; their pictures decide it. A check box and a
switch (1.31, 1.35) are measured as their content against their own fill:
1.4.11 asks 3:1 of what identifies a control's state, which these rows do
not measure on its own.

Control boundaries: 2,876 of 3,086 controls measured with a boundary are
under 3:1 against what surrounds them; 2,061 of them are 1.00, a flat
control on its own background.

## Conclusion

- The desktop falls short of WCAG 2.2 where Adwaita's colours do: dimmed
  text at 3.1 to 3.3:1 in the light style, 3.3 to 3.7:1 in the dark, and
  white on the accent's blue at 3.77:1. High contrast falls short in 26 of
  453 regions, at least 1.01 (a calculator's key, below the method's
  limits) and otherwise as the light style.
- Whether a shortfall is taken -- a darker dimmed text, a darker accent, or
  WCAG's AA left to the high-contrast style -- is the desktop style's
  decision (R11.6), asked in the block's report; until then the numbers are
  what each CI run writes again.
- The regions below 1.5:1 want a look at their pictures before any is
  called a defect: they are where a glyph is thinner than a pixel, a
  control's content is a single small mark, or a region is covered.

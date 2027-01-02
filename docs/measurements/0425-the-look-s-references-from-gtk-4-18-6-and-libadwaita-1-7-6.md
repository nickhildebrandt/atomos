# 0425 -- The look's references from GTK 4.18.6 and libadwaita 1.7.6

**Date:** 2026-12-26, recorded again 2026-12-27 (review round 1)
**Question:** What does GTK 4.18.6 with libadwaita 1.7.6 draw for every
view the window tests reach? The answer is needed as the person's session
draws it, light and dark, at scales 1 and 2, on a machine without a GPU
and on one with a GPU. For each view the record needs the picture, each
widget's role and floating-point bounds, the focus order and the window's
smallest size. It also needs libadwaita's values per style class. The UI
library that replaces GTK and libadwaita must keep the look as it is
today (Nick, 2026-12-26 12:11, point 1; roadmap
[M22.463](../planning/roadmap.md)). Once GTK is gone, these are what it
can be held to.
**Answer:** The answer is a record, not a number. It is kept as evidence
and is not a golden. Its counts are under Results. It holds every view
the window tests reach, 457, in each of eight
variants: `software` and `gpu`, `1x` and `2x`, `light` and `dark`.
It also holds libadwaita's own stylesheets, the rules of the 19 style
classes the apps use (`classes.tsv`) and the nine accent colours
libadwaita computes (`accents.tsv`). The software class is drawn as the
session's apps draw on a machine without a GPU: by GTK's GL renderer on
Mesa's software rasteriser. Its Calculator equals the QEMU desktop
test's screen of the image in every pixel of the window. The GPU class on a real GPU
is the test laptop's run, for QA, with a bundle made for it. High
contrast is not recorded: the owner dropped accessibility while the
record was made (D-20261226-1638, Nick, 2026-12-26 16:38). The few views
the window tests themselves draw in high contrast are in the record,
marked `high-contrast true` in their layout. They are not to be used.
**Consequence:** the UI library's comparison (uicalculatorproof and its
successors) reads this record, not GTK. atomos-style (uistyle) is
written by hand and held to an extract of `libadwaita-1.7.6/` by its
differential test (since 2026-12-31; planned as generated from it, roadmap
M22.505). The record's place is under Evidence.
The capture stays in `atomos-desktop-testkit` (the `reference` module and
targets) for as long as GTK draws, so the record can be made again.

**Not reproducible:** the record's files are not in the repository: the
record (220 MiB), the first record (223 MiB), the repeat (39 MiB) and the
laptop's bundle (290 MiB) are too large for it and were kept on the
workstation, and the runs' two logs were not kept; the command lines
below make the record again.

## How a view is recorded

A run of the window targets with `ATOMOS_REFERENCES` (the record's
directory), `ATOMOS_REFERENCE_RUN` (a name of the run's own) and
`ATOMOS_REFERENCE_VARIANT` (one or more variants, separated by commas)
judges nothing. Each `picture::compare` and `accessibility::compare` a
test asks for records its view instead, under
`<record>/<variant>/<crate>/<golden path>/`:

- `picture.png`: the widget, drawn at the display's scale by the renderer
  GTK chooses for the window's surface (`gsk::Renderer::for_surface`), as
  the session leaves the choice to GTK (the desktop rulebook's R20.1). A
  view drawn by GTK's Cairo renderer is refused: no app of the session
  draws with it. A screen a compositor test read back is kept as it is,
  in each variant.
- `layout.tsv`, laid out when the picture was drawn: a test may draw
  several pictures before it compares one, or close the window first.
  A tree's view is laid out, and drawn, when the tree was read. In this
  order:
  - the header: the run that recorded the view, GTK's and libadwaita's
    versions, the picture's size, the renderer that drew the picture,
    the renderer that draws its window, the render nodes the process
    held with each one's kernel driver (`renderD128 i915`, or `none`
    where Mesa drew in software), the scale, the monitor (pixels,
    millimetres, scale), GTK's text settings (font, font rendering,
    hinting, antialiasing, subpixel order, `gtk-xft-dpi` as GTK holds it,
    1024 times the dots per inch, hinted metrics) and libadwaita's style
    (dark, accent, high contrast);
  - the window's smallest size (`gtk_widget_measure`);
  - the focus order (`focus` lines: the step, the node's index or
    `outside`, the type): the widgets Tab reaches from the window's start
    until it repeats. Selection, scroll positions and the focus are put
    back afterwards;
  - one `node` line for each shown accessible under the drawn widget,
    with these fields:
    - its index, depth, role and type;
    - for a widget, its interface-definition id and its style classes,
      joined by dots;
    - its bounds. For a widget they are `f` and floating-point x, y,
      width and height from `gtk_widget_compute_bounds`, relative to the
      drawn widget. For another accessible they are `i-parent` and the
      whole pixels it reports, relative to its parent;
    - `focusable` or `-`;
    - for a widget that shows a text, the text.
- `tree.txt`: the accessibility tree a test held to its golden, where it
  held one.

GTK tells no program the name of its GL renderer (`GL_RENDERER`), and
reading it from GL takes code the testkit forbids (`unsafe`). The render
nodes stand in for it: Mesa holds a node of the GPU it draws on and none
where it draws in the processor.

Each variant's `session.tsv` names the facts the process drew with: each
face's path and size, the font rules in force and the schema
overrides. `libadwaita-1.7.6/` holds `base.css`, `defaults-light.css` and
`defaults-dark.css` as libadwaita's resources hold them. It also holds
`classes.tsv` (each top-level rule of these sheets whose selector names
one of the classes, on one line, `:not(...)` aside) and `accents.tsv`
(each accent's background colour and its standalone colour on light and
on dark).

**The session's profile** (`reference::Profile::Session`, for the person's
session as the image draws it):

- Faces: the image's own, unpacked from the packages the image installs
  (fonts-cantarell 0.303.1-4: `Cantarell-VF.otf`; fonts-dejavu-core
  2.37-8: four DejaVu faces). They are read under Debian's own rules
  (`/etc/fonts/conf.d`), and no other face is accepted.
- GTK reads its settings from the desktop's schemas' defaults, not its
  built-in ones: through GSettings's memory back end, with no portal
  (`GDK_DEBUG=no-portals`): "Cantarell 11", automatic font rendering,
  slight hinting. In the session every GTK 4 app reads its settings
  through atomos's Settings portal instead (`atomos-portal`, `settings`),
  which serves the person's values in dconf over the image's compiled
  schemas' defaults. The profile holds the two equal where the person has
  set no value, as in a fresh session: the image installs no default of
  its own over the schemas'. Of these settings, GTK 4.18's automatic font
  rendering takes only the font's name and the text scaling factor
  (below).
- The colour scheme is set as a person sets it: `org.gnome.desktop.interface`
  `color-scheme`, before libadwaita starts and before each test.
- Weston 14 runs headless at the variant's scale with its GL renderer
  (`--renderer=gl`), and `GSK_RENDERER` is unset: GTK chooses its
  renderer. The software class holds Mesa to its software rasteriser
  (`LIBGL_ALWAYS_SOFTWARE=1`, for Weston and the tests), whatever GPU the
  machine has.

**What reached means** (`reference::judged`, the ignored test
`judged`): the views reached are the PNG and text goldens of every crate
whose manifest depends on `atomos-desktop-testkit`. A record is whole
when each variant holds a `layout.tsv` for each of them, recorded by the
run the judge is told of, and no view an earlier run left. The judge
prints the counts and each view that is lacking, that no golden names,
or that an earlier run left.

## Why the first record's glyphs differed from the image's screen

The first record (2026-12-26) drew the software class with GTK's Cairo
renderer. Its Calculator, compared with the QEMU desktop test's screen
of the image, had the same geometry, but 30,621 pixels differed by one
step and 2,341 by more, the glyphs by up to 146. Two causes were
candidates; neither is one, and the third is proven:

1. **Not the monitor's millimetres.** Weston's headless output says
   1280x1024 mm. GTK 4.18.6's automatic font rendering never reads them:
   `gtk_widget_update_pango_context` (`gtk/gtkwidget.c`, Debian's source
   of 4.18.6+ds-2) sets the same options on every monitor -- grey
   antialiasing, slight hinting, no hinted metrics, glyph positions not
   rounded -- and `gdk_monitor_get_dpi`, the one function that reads the
   millimetres, is called only by GTK's inspector.
2. **Not the settings' path.** With automatic font rendering, the
   settings GTK draws text by are the font's name and the text scaling
   factor (`pango_cairo_context_set_resolution` with the style's dpi).
   GTK's Wayland back end translates the same keys of
   `org.gnome.desktop.interface` from GSettings and from the portal
   (`gdk/wayland/gdkdisplay-wayland.c`, its table of translations), and
   both give "Cantarell 11" and a factor of 1.0, 98304 as GTK holds it.
3. **The renderer.** The session gives Mesa's software rasteriser and
   GTK's Cairo renderer to the compositor and the shell's parts alone
   (`atomos-modules`, the drawing unit's file, `EnvironmentFile=` of
   those units). The apps are given nothing, as R20.1 says, so on a
   machine without a GPU -- every QEMU machine -- GTK draws them with its
   GL renderer on llvmpipe (Q-655, open). The first record's GPU class,
   drawn so on the VMs, equals the QEMU screen in every one of the
   134,392 opaque pixels of the Calculator's view. Its software class,
   drawn by Cairo, puts the title half a pixel lower, and every glyph
   differs.

So the software class is now drawn as the GPU class was drawn on the VMs,
and both classes on the VMs draw the same pixels. The libraries were
already the image's: the image takes Debian 13 as the archive stands when
it is built (the desktop test's build pins no packages), and every
package below was uploaded before the desktop test's screen was taken
(2026-12-24); the latest, FreeType's, on 2026-10-11.

## Setup

- **Machine:** atomos-build16, an Azure build VM: AMD EPYC 9V45, 64
  vCPUs, 251 GiB, Linux 6.12.122+deb13-cloud-amd64, no GPU. The repeat
  ran on atomos-build7, of the same kind. Neither has a package of this
  record's installed.
- **The libraries,** Debian 13's: GTK 4.18.6+ds-2, libadwaita
  1.7.6-1~deb13u1, Pango 1.56.3-1, Cairo 1.18.4-1+b1, FreeType
  2.13.3+dfsg-1+deb13u2, fontconfig 2.15.0-2.3, HarfBuzz
  10.2.0-1+deb13u1, pixman 0.44.0-3, GLib 2.84.4-3~deb13u5, Mesa
  25.0.7-2+deb13u1, Weston 14.0.2-1, gsettings-desktop-schemas 48.0-1.
- **The faces:** `apt-get download fonts-cantarell=0.303.1-4
  fonts-dejavu-core=2.37-8`, unpacked with `dpkg-deb -x` into
  `/var/tmp/uireferences-faces/root` on each VM. Nothing was installed.
  The faces' SHA-256 digests are equal on both VMs, and equal those of
  the same package versions as installed on the coordinator's Debian 13
  machine.
- **The GPU class** on these VMs is GTK's GL renderer on llvmpipe as
  well, with no render node held: the same pixels as the software class.
  On a real GPU the GL renderer is the same code, but the driver
  differs. That run is the laptop's, below.
- **The tree:** the record was made from tree `d0c26ce825af`
  (`git write-tree` of the block's staged tree, on develop 9a4eb681d9).
  What changed after it changes no recorded byte: this measurement, the
  roadmap, the reference module's description of the settings' path, and
  the order of one derive's traits. The laptop's bundle was made from tree
  `928930a9e704`, which differs from it in the first three alone.

## Command lines

One run of the eight variants, side by side, on atomos-build16, from the
root of the block's tree on the VM:

```text
ATOMOS_REFERENCES=$PWD/target/record-0425c \
ATOMOS_REFERENCE_RUN=0425c \
ATOMOS_REFERENCE_VARIANT=software-1x-light,software-1x-dark,software-2x-light,software-2x-dark,gpu-1x-light,gpu-1x-dark,gpu-2x-light,gpu-2x-dark \
ATOMOS_REFERENCE_FACES=/var/tmp/uireferences-faces/root \
nice -n 19 cargo test --locked --no-fail-fast \
  -p atomos-archive-manager -p atomos-calculator -p atomos-camera \
  -p atomos-clocks-alarms -p atomos-clocks -p atomos-compositor \
  -p atomos-console -p atomos-desktop-kit -p atomos-document-scanner \
  -p atomos-files -p atomos-greeter -p atomos-login-client \
  -p atomos-polkit-agent -p atomos-shell -p atomos-shell-interface \
  -p atomos-sound-recorder -p atomos-system-monitor \
  -p atomos-system-settings -p atomos-text-editor -p atomos-weather --tests
```

The judge:

```text
ATOMOS_REFERENCES=<the record> ATOMOS_REFERENCE_RUN=<its run> \
cargo test --locked -p atomos-desktop-testkit --test judged -- --ignored --nocapture
```

The repeat, `software-1x-light` and `gpu-1x-light` on atomos-build21,
wrote into `record-0425c-again4` (run `0425c-again4`). The two were
compared file by file, the run's line of each layout aside.

## Results

**The judge,** exit 0:

| variant | views reached | recorded | lacking | of an earlier run |
|---|---|---|---|---|
| each of the eight | 457 | 457 | 0 | 0 |

Each variant holds 456 pictures and 195 trees, one for each text golden.
(The first record's description said 346 trees: it had counted the views'
directories named `tree.txt` as well.) The one view without a picture is
the desktop kit's `operations-header` tree, whose widget draws nothing of
its own; its layout says why. The compositor's 5 screens have a `source`
line in place of a widget's layout. The views by crate: archive manager
30, calculator 29, camera 12, clocks 60, compositor 5 (its screens, the
same in each variant), console 14, desktop kit 33, document scanner 33,
files 13, greeter 8, polkit agent 8, shell 30, sound recorder 24, system
monitor 51, system settings 37, text editor 25, weather 45. The record is
220 MB.

The header lines say what drew each view:

- **Renderer:** `GskGLRenderer` for the 451 pictures of a widget in each
  variant, and for their windows; `render nodes none` in each: Mesa drew
  in software on both classes.
- **Text settings:** "Cantarell 11, Automatic, hintslight, antialias,
  `gtk-xft-dpi` 98304, that is 96 dpi". The 9 large-text views of the
  clocks, the text editor and the weather, which their tests switch on,
  are at 147456, that is 144 dpi.
- **Monitor:** 1280x1024 at the variant's scale. Weston's headless output
  says 1280x1024 mm, which nothing GTK draws by reads (above).
- **Style:** `accent Blue` everywhere.

**How close the record comes to the image's own screen.** The
Calculator's basic view in software-1x-light, compared with the QEMU
desktop test's first-window screen of the same develop
(`crates/atomos-cli/tests/golden/desktop/atomos-calculator.ppm.gz`, cut
at 460,229, 360x374): all 134,392 opaque pixels are equal, and so are
gpu-1x-light's. The window's four rounded corners, which the screen shows
over the desktop's background and the record over nothing, are the only
pixels that differ.

**The tests' own high contrast and large text.** 22 views of each
variant are drawn in high contrast by their own tests: the
`high-contrast` goldens of eleven apps, and four views of the desktop
kit (`location-header`, `operations-sidebar`, `sidebar-page`,
`sidebar-split`). 9 views are drawn in large text. Their layouts say so.
Both features are dropped (D-20261226-1638), so these views are not to
be used.

**The tests that failed in the capture,** which records rather than
judges: of 13,639 tests in the eight variants, 72 failed. Every failure
is one of these:

1. **The test's own assumptions against the variant.**
   - Tests that assert the default style is light fail in the dark
     variants: the dark tests of the calculator, the clocks, the console
     and the text editor (`!styles.is_dark()`, and the source views'
     scheme).
   - The document scanner samples a picture at logical coordinates, so
     it fails at scale 2 (`a_page_view_alone_draws_what_it_holds`).
   - The camera expects GTK's Cairo renderer, which converts a
     shared-memory format that GTK's GL renderer takes itself, and says
     the window drawn by the processor as Cairo's (three tests, in every
     variant).
2. **A finding of the product.** In the session's own faces, the
   Calculator's Conversion view asks for 298 px where its smallest
   window gives 294. At 1020 and 740 wide, libadwaita warns:
   `AdwTabOverview ... exceeds AtomosCalculatorWindow height: requested
   298 px, 294 px available` (`small.rs:60`, three tests, every
   variant). The window tests draw with DejaVu and do not see it.
   Carried by roadmap M22.620.
3. **A crash of GTK's GL renderer on llvmpipe.** The greeter's test
   `top_bar::larger_text_and_high_contrast_are_switched` ends its process
   with SIGSEGV in every variant. Both features are dropped, so the test
   goes with them (block accessremoval). The greeter's views were
   recorded nonetheless (the judge).

**Two runs, byte for byte.** The repeat on another VM (build21), for one
variant of each class. libadwaita's files are equal. Of the views both
runs hold, every picture and every tree is equal but three pictures, and
every view's widget bounds (`f` lines), focus order and smallest size are
equal. What differs has two causes, the first record's:

| variant | files differing | cause |
|---|---|---|
| software-1x-light | 3 pictures and 3 layouts of the archive manager's `extract`, `new-archive` and `properties` dialogs | each dialog shows its test's temporary directory, whose name is random (`operated-Vdqls8` against `operated-VADpJj`) |
| software-1x-light | 11 more layouts: the camera's `refused` and `unserved`, the greeter's `prompt`, the sound recorder's `high-contrast`, `narrow` and `opened` | the bounds of a stack page's accessible (`AdwViewStackPage`, `GtkStackPage`), which GTK reports from the page's last allocation: a page not shown keeps whatever size it last had, or none |
| gpu-1x-light | the same 6 files of the archive manager, and 18 layouts of the camera, the clocks, the document scanner, the files and the sound recorder | the same two causes |

The stack pages' `i-parent` lines are to be read as unstable. In the
repeat's `software-1x-light`, the document scanner's test process ended
by SIGSEGV in `the_status_page_searches_then_says_no_scanner_is_found`,
after GTK's criticals `gtk_box_remove: assertion 'GTK_IS_BOX (box)'
failed`, so its 33 views are missing from the repeat. Those criticals
come in every run (110 times in the record's); the crash came once in
the four runs of this round. It is a finding of the product, carried by
roadmap M22.624.

## The laptop's run (the GPU class on a GPU)

The brief asked for this as a claim through decision 0263's harness. That
harness keeps to the C library and to `/run` (0263, its harness's
bounds), and the capture needs Weston, GTK, the tree and the test
programs; so the run is a bundle QA runs instead, and that is a departure
from the brief. The bundle is `laptop-bundle/`, not in the repository
(above; its `README.md` says all): the test programs built from tree
`928930a9e704`, the tree itself, Debian 13's Weston 14 and the libraries
it loads, the faces, `SHA256SUMS`, and `run.sh`. As root, `run.sh` checks
the sums, adds Weston's files to `/usr` where the image has none (in
memory, as the laptop's release runner adds its tools), lays the tree at
the path the programs were built at, checks what the harness needs of the
machine and stops naming what is missing, then runs every test program as
`nick` in the four `gpu-*` variants and the judge. Its record is a GPU's
only where its layouts say `renderer GskGLRenderer` and
`render nodes renderD128 i915`. Nothing was started on the laptop; QA
runs it.

## Not recorded

- **libadwaita's demo and GTK's widget factory.** These need packages
  that may not go on a gate VM, so they need a throwaway VM: block
  uireferences2.
- **Values with `var()` and `@define-color` resolved per style class.**
  The sheets and the class rules are recorded raw. Resolving them is
  uistyle's.
- **The GPU class on a GPU.** The laptop's run, above.
- **The apps as GTK's Cairo renderer draws them.** The session draws no
  app with it today (R20.1). Should Q-655 be answered (b) -- Cairo for
  the apps where the compositor draws in software -- the first record's
  software class is that case: it is kept under Evidence.
- **Views a test only asserts and never compares to a golden.** They
  are not reached in the sense of the judge.
- **Accent colours other than blue,** as views: their values are in
  `accents.tsv`.

## Evidence

Kept outside the repository (above):

- `record-0425c/`, the record, in the layout above: build16's
  `record-0425c`, eight variant directories and `libadwaita-1.7.6/`.
- `record-0425/`, the first record (2026-12-26): its software class drawn
  by Cairo, its GPU class by GL on llvmpipe; superseded, kept for Q-655.
- `laptop-bundle/`, the laptop's run.

- `record-0425c-again4/`, the repeat.

The runs' logs, `uireferences-recordc-kept.log` and
`uireferences-againc.log`, were not kept (above).

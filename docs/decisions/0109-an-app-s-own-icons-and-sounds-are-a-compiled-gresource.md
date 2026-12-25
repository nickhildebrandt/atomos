# 0109 -- An app's own icons and sounds are a GResource, compiled once and held to the compiler

**Date:** 2026-12-18 · **Status:** amended; accepted 2026-12-25 (the coordinator, on the
review of M0.129: built, a detail of the implementation); before: proposed (the coordinator's, for the
port of GNOME Clocks 51.0; rule R10.3 asks for this decision); §2 and §4
amended 2026-12-25 (below) ·
**Paragraphs:** §3, §5d rules 7 and 32, §11 ·
[the desktop's rulebook](../desktop/rules.md) ·
[the Clocks' porting specification](../desktop/ports/clocks.md) ·
**Amended by:**
[0393](0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md),
2026-12-26: the GResource ends with each port

> **Amended 2026-12-26** by
> [0393](0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md)
> (the owner's order of 2026-12-26 12:11, D-20261226-1736): an application on atomos's own
> user interface library has no GResource. Its symbolic and full-colour
> icons are compiled into the icon pack (`atomos-icon-pack`, written by
> `cargo xtask icons`, block uiiconpack), and its sounds into the
> application. This record holds for each GTK application until its port
> lands; the record the block uirulebook2
> writes supersedes it when the last one is gone.

## Context

GNOME Clocks 51.0 draws seven icons of its own inside its window -- the
four pages' icons of its view switcher, two of them again centred for the
empty pages, and the silent sound's crossed-out bell -- and plays 23 sounds:
22 alarm sounds and the timer's. The Adwaita icon theme 48.1 that
libadwaita brings has one of the seven names (`alarm-symbolic`) and none of
the others. Upstream compiles the icons, the timer's sound and one alarm
sound into its GResource with `glib-compile-resources` at build time and
installs the other 21 alarm sounds under `/usr/share/sounds/`, where a
sound that a new version moves or renames no longer matches the alarm that
names it (upstream issue #449).

The rulebook has no place for either. Rule R10.3 takes icons from the
Adwaita theme and says that an icon of an app's own inside the window is a
reason to make a GResource and to amend the rule. Decision 0104 compiled
nothing into a GResource because no app needed one, and took a GResource
up "when an app has resources that must be one". Rule R5.2 embeds
templates with `#[template(file = ...)]` and runs no resource compiler and
no build script on a build path (§3).

A GTK icon theme finds an icon of the app's only by a resource path
(`IconTheme::add_resource_path`) or a directory on disk; a symbolic icon is
recoloured only when the theme finds it. So the icons must be a GResource.

## Decision

An app's own in-window icons and its sounds are **one GResource per app,
compiled once by GLib's `glib-compile-resources` as a developer's step,
committed, and held to the compiler's output by an oracle test**, as the
compiled settings fixture is (R8.4):

1. **The sources** are in the crate's `data/resources/`: the icons as
   `icons/scalable/actions/<name>.svg`, the sounds as `sounds/<name>.oga`,
   and the manifest `de.ts13.atomos.<App>.gresource.xml`, its prefix the
   app id with slashes (`/de/ts13/atomos/<App>`). An icon is listed with
   `preprocess="xml-stripblanks"`, as upstream lists its own.
2. **The compiled resource**, `data/resources/<app>.gresource`, is made by
   `data/resources/make-resource.sh`, which runs
   `/usr/bin/glib-compile-resources --sourcedir . --target <app>.gresource`
   on the manifest, and is committed. Two runs give the same bytes; the
   compiler writes no time, path or random number into its output.
3. **Embedded**: the program includes the file with `include_bytes!`, held
   at an 8-byte alignment by a `#[repr(align(8))]` wrapper so that GLib uses
   the bytes where they lie (`g_resource_new_from_data` copies data that is
   not pointer-aligned), registers it once with `gio::resources_register`,
   and gives its icon directory to the display's icon theme with
   `IconTheme::add_resource_path("/de/ts13/atomos/<App>/icons")`. A sound
   is played from its `resource://` path by name.
4. **Held by an oracle test**: a test of the app compiles the manifest
   again with `glib-compile-resources` into a temporary directory and fails
   if the committed file differs, naming `make-resource.sh` as the remedy.
   A changed icon or sound that was not compiled again cannot land.
5. **A source made from upstream's** is made by a script of its own beside
   the manifest, also a developer's step: the Clocks' alarm sounds are
   upstream's FLAC files, encoded by `make-sounds.sh` with
   `oggenc -Q --serial 0`, the command upstream's build runs, whose fixed
   serial number makes the output reproducible.

This amends **R10.3**: an icon the Adwaita theme does not have is the
app's own, in its GResource. It narrows decision 0104's "nothing is a
GResource" to what 0104 was about: **R5.2 stands** -- templates and the
stylesheet stay compiled in by `#[template(file = ...)]` and
`include_str!`, and no build path runs `glib-compile-resources`, `oggenc`
or a build script.

*Amended 2026-12-25* (roadmap M12.41, block keepawake): the oracle of
point 4 may write the bundle itself -- under `ATOMOS_BLESS=1`, by `cargo
xtask bless --ignored <crate> lib the_compiled_resource_is_glib_s`, as
`ci/generated.tsv` names it -- in place of point 2's `make-resource.sh`, and
names that as the remedy: one step, the compiler GLib's as before, and no
new shell script (the owner, 2026-12-23: a shell script is a makeshift,
CONTRIBUTING's "Nothing makeshift ships"). The shell's bundle
(`atomos-shell`, its keep-awake icon) is the first so written. So that
one way is left, roadmap M12.109 (claimed 2026-12-25, the coordinator's
ruling on keepawake's review) moves the six apps' bundles -- the
Calculator's, Clocks', Console's, System Settings', Text Editor's and
Weather's -- onto their oracles and removes their scripts; point 2's
script is then struck. Until that row lands, the six scripts are the
one path left to move, not a second way to keep.

## Consequences

- The Clocks carry their resource, 1,825,232 bytes, in the program: 23
  sounds (1.8 MB) and seven icons. The image installs no sound files and the
  program opens none, so a sound is never missing or moved (upstream #449)
  and a confinement has no path of another program's to grant (R1.4).
- Every machine that runs the oracle test has `glib-compile-resources`
  (Debian's `libgio-2.0-dev-bin`, which `libgtk-4-dev` brings) and
  `xmllint` (`libxml2-utils`), which `xml-stripblanks` runs. Only the
  developer who changes a sound needs `oggenc` (`vorbis-tools`).
- A GResource's content is binary in review: what changed is read from the
  sources beside it, and the oracle test holds the binary to them.
- The licences of the sounds are their own, named per sound in the crate's
  `ATTRIBUTION.md`, their texts in `LICENSES/`.

## Alternatives

- **Each file embedded on its own with `include_bytes!`**: works for the
  sounds (`gtk::MediaFile::for_input_stream`), not for the icons, which an
  icon theme finds only in a resource or a directory; two ways for one
  kind of thing.
- **Installed files**, as upstream installs its alarm sounds: a path the
  image must lay and the program must find, issue #449's failure, and a
  file of another place a confinement must allow.
- **A build script**, running `glib-compile-resources` or writing the
  resource with the `gvdb` crate: an external command or a new dependency
  on every build path (§3), for an output that changes only when a
  developer changes a source. Compiled once and held by the oracle, the
  build reads a committed file and GLib's own compiler is still the judge.
- **Adwaita's icons in place of upstream's**: six of the seven names are
  not there, and the owner's "the same layout, look and feel" (the
  rulebook's §1) takes upstream's look over.

## Amendment of 2026-12-25: the oracle test makes the file, and no script

§2 had a developer's script, `data/resources/make-resource.sh`, compile the
resource, and §4 an oracle test compile it again and fail, naming the
script; R8.4's settings fixture was made the same way, by a
`tests/fixtures/settings/make-fixtures.sh` beside each. Twenty such scripts
stood beside twenty tests that ran the same compiler on the same sources
(archreview-r37 R37-9, strand B2-1): two ways of making one file, the
tests' copies of the command already apart from one another (the Console's
and System Settings' resource tests and all fourteen schema tests ran the
compiler with the test's environment, the other four with a cleared one,
the scripts with the shell's), and a file the person blessed by hand while
`ATOMOS_BLESS=1` blessed every other golden. Now every one runs it with a
cleared environment.

- **§2, amended.** The compiled resource is made by its oracle test:
  GLib's `glib-compile-resources` compiles the manifest into a scratch
  directory, and the bytes are the committed file's golden, compared or,
  under `ATOMOS_BLESS=1`, written where they differ -- through the one
  compare-or-bless, `atomos_testkit::golden::held`, by
  `atomos_desktop_testkit::compiled::resource`. `cargo xtask bless
  --ignored <package> window <its test>` runs it so, and `ci/generated.tsv`
  names that command as the file's generator. The script is gone. Two runs
  still give the same bytes, and the compiler is still run by no build.
- **§4, amended.** The oracle test is the file's maker and its judge in one
  path: not blessing, it fails where the committed file differs, with the
  first byte that differs and the remedy every golden's failure names.
- R8.4's compiled settings fixture is made the same way, by
  `atomos_desktop_testkit::compiled::schemas` (rule R8.4 amended with this),
  and its fourteen scripts are gone. The portal's settings fixture keeps its
  `make-fixtures.sh`: it also compiles three dconf databases, which no test
  of the portal compiles again, so no oracle makes it.
- **§5 stands:** the Clocks' sounds are made from upstream's FLAC files,
  which the tree does not hold, by `make-sounds.sh`.


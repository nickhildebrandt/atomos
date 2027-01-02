# keyboard

## Summary

What the keys mean. A Linux system has two keyboards — the text console has a
keymap, and everything else uses an X11 layout — and Debian settles that with
one file under two names: `/etc/default/keyboard`, which `console-setup` reads,
and `/etc/vconsole.conf`, which systemd reads and which is a link to the first.
This module writes the file, makes the link exactly as Debian does, and
installs `console-setup`, which is what actually loads the layout on the
console.

## Parameters

| Field | Type | Default | Required | Meaning |
| --- | --- | --- | --- | --- |
| `keyboard` | string | none: a choice | yes | One X keyboard layout code in lowercase letters — `de`, `ch`, `fr`. `us` is recommended, and `atomos init` writes it ([decision 0100](../decisions/0100-no-implicit-choices.md)) |

There is no field for a model, a variant or options — and so `keyboard` holds
**one layout**: switching between layouts is an XKB option, and without one a
second layout could never be reached on the console, nor in a kiosk with no
desktop of its own to switch; `de,us` is refused at `keyboard` (Q-088). That
one layout is the machine's: the console's, the early prompts', the login
screen's at its start, and that of persons who chose none. Several layouts
are offered by the project's `keyboards` (decision 0282's layout, M3.180),
and a person's own layouts are the desktop's `Person` setting among them,
chosen in the Settings and switched with Super+Space, the login screen
taking the chosen person's last ([decision 0413](../decisions/0413-the-person-s-language-region-and-keyboard-the-machine-s-time-zone-an-english-command-line.md) point 4;
built by its own block, not by this module).

**The machine's layout, a machine setting** ([decision
0410](../decisions/0410-one-configuration-interface-every-option-declared-once-fixed-as-a-rule-preset-or-locked-no-service.md)
point 12, amended 2027-01-02; the owner's D-20261227-2253-14 and
D-20261228-0305-9; decided, not built yet). The machine's layout becomes
one of its two machine settings. The project's `keyboards` is its offer,
and the project presets it with `presets.machine` or fixes it with
`locked.machine` (03-yamlchoices, 03-presetsyaml). Where the offer holds
more than one layout and nothing locks it, the machine's layout may be
selected: at installation, or later at the machine by an administrator
with the command line's `preference set` on the keyboard's name at the
machine's level (05-preferencenoun); the selections' one writer
(04-selectionsservice) writes the selection into the machine record on
the ESP. There it is kept over every restart, update and fallback, and
atomos-init projects it into `/etc` at every start. The layout in force
is shown with its source: the project's preset, the only layout offered,
the selection with who made it, when and through what, or the lock "Set
by" its holder; a selection the image no longer offers, or one under a
lock, is kept unread and said as a warning. Until those blocks land, the
machine's layout is this module's `keyboard`, as above; systemd's
`localectl set-keymap` is refused already, by Debian's policy of the
system bus for localed's setters (`systemd-localed-read-only.conf`), and
stays refused (D-20261231-0818-2).

```yaml refused keyboard
# gw01.atomos.yaml
keyboard: de,us
```

What the file says for `keyboard: de`, below the header every system file
carries:

```
XKBMODEL="pc105"
XKBLAYOUT="de"
XKBVARIANT=""
XKBOPTIONS=""
BACKSPACE="guess"
KEYMAP=de
```

The quotes are part of the format: `console-setup` sources the file as a shell
fragment. `BACKSPACE="guess"` is what Debian's own installer writes. `KEYMAP` is
systemd's spelling of the same fact, and it is in this file because this is the
file systemd is pointed at.

`/etc/vconsole.conf` is a relative link, `default/keyboard` — byte for byte what
Debian's own `tmpfiles` rule writes, so the two agree and nothing has to win.

console-setup's two units, `keyboard-setup.service` and
`console-setup.service`, start early and without systemd's default
dependencies, so nothing stopped them as the machine stopped: a reboot in a
first start made the console's start, queued before the stop, with the
machine half stopped, and its font refused (docs/boot/testd.md, "Its
stops"). Each gets the pair an early unit of atomos's own has, `Conflicts=`
and `Before=shutdown.target`, in a drop-in of this module's,
`15-atomos-stopped.conf`: the stop cancels a start still to come.

`console-setup.service` opens each text console in turn to set its font, and a
unit that hangs up a console as it starts (`TTYVHangup=`) ends whoever has it
open. So every such unit -- the one that holds the console of a desktop's, a
kiosk's or the login screen's session, and a kiosk's program that draws in
text -- starts after it, an edge the unit builder writes. The session itself
waits for that only through its console's holder.

The desktop reads the same file and adds one option of its own, a compose key:
`compose:menu`, the Menu key, so that `Menu a e` types the ligature ae next to
the layout's own dead keys — or `compose:rctrl`, right Ctrl, where the
machine's keyboards say they have no Menu key, as most laptops' do not. A
German keyboard has no other key to spare — Right Alt is AltGr, Caps Lock
locks capitals, Super is the shell's — and Shift+F10 still opens a context
menu. The compositor reads which keys each keyboard has from the kernel
(`/sys/class/input`) as it starts; a compose key the file's options name
already, or an option that gives the key another use, wins. The file stays as
written, as the console has no compose
([decision 0222](../decisions/0222-input-methods.md)).

## Prerequisites

[`system-file`](system-file.md), [`systemd-unit`](systemd-unit.md),
[`apt`](apt.md) and [`packages`](packages.md).

What applies the layout at boot is `console-setup`'s two units:
`keyboard-setup.service`, for `sysinit.target`, before the first login, and
`console-setup.service`, for `multi-user.target`. The package's script
enables both; `apt` takes that back, as it does for every package (Q-398),
and the module enables them itself after the install. The first is the unit
builder's one name of what loads the console's keymap,
`systemd::KEYMAP_LOADED`: every unit that takes what is typed at a console --
the vault's and the early key's prompts and the password agents -- starts
after it, by an edge ([systemd-unit](systemd-unit.md), "What is typed at a
console"), so that a passphrase is typed in this layout and not in the
kernel's US map.

**The font's error at every start without a screen.** console-setup's font
script says `setfont: ERROR kdfontop.c:212 put_font_kdfontop: Unable to load
such font with such kernel version` where a console has no driver that takes
a font: kbd 2.7.1 prints it where the kernel answers `KDFONTOP` with
`ENOSYS` (`src/libkfont/kdfontop.c:211-213`), which Linux 6.12 answers for a
console whose driver has no `con_font_set` (`drivers/tty/vt/vt.c:4810`
@v6.12.122), the dummy console's (`drivers/video/console/dummycon.c` names
none). Seen in the QEMU captures of the clarity review's sixteenth round: a
machine with no screen (`Console: colour dummy device 80x25`, no framebuffer
at all), and a desktop's consoles while they were still on the dummy console
under `fbcon=map:9`, before `bochs-drm` brought the framebuffer 0.6 s later;
never on a real screen. It is no fault of the font chosen. Where the font is
loaded from moves with the keymap to `systemd-vconsole-setup` (M24.21), whose
`setfont` meets the same answer for a `FONT=` on such a console and which
says it as a notice (`vconsole-setup.c:380-384`, systemd 257): which font,
and on which consoles, is that move's to decide, its place `FONT=` in
`/etc/vconsole.conf` (the coordinator, 2026-12-28; recorded on M24.21's row
with these captures).

**The keymap is compiled once, at build time** (M15.31). console-setup's
script compiles it as the package is installed, with `ckbcomp`, into
`/etc/console-setup/cached_*`. At boot `console-setup.service` would run
`setupcon --save`, and with it `ckbcomp` -- a Perl program -- unless the cache
looks newer than its configuration, and every time stamp in an image is 0, so
it never does: every boot compiled the keymap again. A drop-in of the
module's, `20-atomos-cached.conf`, has the unit run the cached
`cached_setup_font.sh` instead -- the font and UTF-8 on every console, which
is what `setupcon` applies from the cache. The keymap is
`keyboard-setup.service`'s, which loads the cached one already; a console
that comes later gets its font from the package's udev rule, from the same
cache. The package's unit and script stay as shipped
([§12a](../../CONTRIBUTING.md#12a-debians-packages-stay-debians)), and a
finished image carries no Perl to compile with
([Q-402](../build/packages.md#6-the-package-tooling-taken-out)).

The order inside the step matters. The file is written **first** and
`console-setup` installed **second**, through the package module
([§5a](../../CONTRIBUTING.md#5a-shared-logic-is-a-module-not-a-copy)), so that
`keyboard-configuration` preseeds itself from a layout that is already there
rather than from a default. Nothing asks a question: every package is installed
non-interactively with every question marked as seen.

Why a package rather than a unit of our own: `systemd-vconsole-setup.service` is
not in Debian's systemd package — Debian leaves the console keymap to
`console-setup` — so without it the console keeps the kernel's built-in layout
whatever the file says. A unit of our own running `loadkeys` would be smaller,
and would need a capability grant and a supplementary group to reach
`/dev/tty0`. `console-setup` is the path the distribution takes, and a great
deal of other software is built on top of it.

## Declared ports

None.

## Hardening

No directive of its own. Installing `console-setup` brings `debconf` into the
build, where nothing in it is ever asked; the finished image carries neither
debconf nor the Perl `ckbcomp` needs ([the package
tooling](../build/packages.md#6-the-package-tooling-taken-out)).

What the module writes is **guarded**. It used to write a file at
`/etc/vconsole.conf`, and Debian's `/usr/lib/tmpfiles.d/debian.conf` carries an
`L+` rule that replaces whatever is there with the link on every package
install — so the keymap survived until the next package and then quietly
vanished. A build in which a package replaces a file a module wrote now
**fails**, naming the file, the module and the package run ([what a package may not take](../build/modules.md#what-a-package-may-not-take)).

## Tests

| Claim | Level | What is asked | What it proves |
| --- | --- | --- | --- |
| `system:keyboard/file` | L1 | `/etc/default/keyboard` contains `XKBLAYOUT="<layout>"` | That the file says it, in the format `console-setup` reads |
| `system:keyboard/console` | L1 | the same file contains the line `KEYMAP=<first layout>` | That systemd's spelling is there too, naming one keymap |
| `system:keyboard/live` | L3 | The map the kernel is holding (`dumpkeys --keys-only --numeric`) against the keymap console-setup compiled from the layout when the image was built (the one `/etc/console-setup/cached_*.kmap.gz`), compared on every key that produces a character | The console types with this layout. True whichever service applied it, and false when nothing did — which is the state the image was in until somebody looked |
| `system:keyboard/stopped_with_the_machine/keyboard-setup.service`, `/console-setup.service` | L1 | The unit's `/etc/systemd/system/<unit>.d/15-atomos-stopped.conf` says `Conflicts=` and `Before=shutdown.target` | The machine's stop stops it: a start of it still queued as the stop begins is cancelled. That systemd holds to it, every acceptance test's judgement of the machine's stops shows ([its stops](../boot/testd.md#its-stops)) |
| `system:keyboard/compiled_once` | L3 | No file `cached_*` in `/etc/console-setup` is younger than the image's time stamps, which are all 0, and the keyboard's cache is there. Broken by touching the cache, as a compile at boot rewrites it | No boot compiles the keymap: `ckbcomp` is Perl, which a finished image does not carry (Q-402) |

The module's own tests (`crates/atomos-modules/tests/settings.rs`) are L1: the
file carries the quoted XKB fields, `BACKSPACE="guess"` and `KEYMAP`;
`/etc/vconsole.conf` is the link `default/keyboard` and not a file; and the
recommended layout, `us`, is written with a header saying it came from
`keyboard`.

**The program that reads it** ([§7](../../CONTRIBUTING.md#generated-configuration-is-validated-by-the-tool-that-reads-it)):
`the_console_compiles_the_keymap_the_file_names` sources `/etc/default/keyboard`
as Debian does, hands its variables to `ckbcomp`, which builds the console's
keymap from the X keyboard data, and has `loadkeys -u -m` compile that into
the kernel's table without loading it. A German keyboard has Z on keycode 21
(`U+007a`), an American one Y (`U+0079`). `ckbcomp` exits 2 for symbols it
cannot map on every layout, so its status is not what is asked. The
`mechanism` stage runs it.

## Pitfalls

**There is no variant.** A variant appended to the layout is refused, in either
spelling, and so is an uppercase code — there is no field to put it in instead:

```yaml refused keyboard
# gw01.atomos.yaml
keyboard: de-nodeadkeys
```

`XKBVARIANT` is always empty, and `XKBMODEL` always `pc105`.

**One layout, never a list.** `de,us` is refused at `keyboard`: there
is no field for an option that switches between layouts, and the console takes
one keymap, so on the console — and anywhere nothing else offers a switch — the
second one could never be reached ([Q-088](../QUESTIONS.md)). Write the layout
the machine is typed on.

```yaml refused keyboard
# kiosk01.atomos.yaml
keyboard: de,us
```

**Do not write `/etc/vconsole.conf` yourself.** A file there is replaced by
Debian's `tmpfiles` rule on the next package install. A `files` copy to it, or
to `/etc/default/keyboard`, is refused by the check step, because this module
writes both — [the complete list](files.md#pitfalls) is on the `files` page.

## Example

The minimum, a machine's file that says nothing: a US layout.

```yaml
# gw01.atomos.yaml
```

A machine somebody stands in front of in Germany — its clock is its site's,
which the project says:

```yaml
# gw01.atomos.yaml
keyboard: de
locale: de_DE.UTF-8
```

## See also

- [locale](locale.md) — the same arrangement, one file under two names, for the language
- [timezone](timezone.md), [hostname](hostname.md) — the rest of the machine's identity fields
- [apt](apt.md) — how `console-setup` is installed
- [system-file](system-file.md) — how the file and the link are written

# 0434 -- Console keymaps made at the build from the XKB layouts, loaded by systemd-vconsole-setup; zic a tool of the build only

**Date:** 2026-12-27 · **Status:** accepted 2026-12-27, the coordinator's
D-20261227-1347-3 (delegated, 13:47), answering the study clibsleft's
questions F4 and F5 from the owner's decisions; recorded by the block
consolekeymap, the first of its two carriers to land (the other is
04-modulesrecipes, roadmap M24.21) · **Paragraphs:** §4, §12a · roadmap
M24.19, M24.21

## Context

A machine's console keymap is what a person types the vault's passphrase in
at a start (REQ-VAULT-98). Debian's console-setup compiled it at the build
with `ckbcomp`, a Perl program, and loaded it with `keyboard-setup.service`;
with the exit from Debian ([decision 0300](0300-the-exit-from-debian.md))
console-setup goes, and M24.21 planned systemd's `systemd-vconsole-setup`
loading kbd's legacy keymap of the layout's name. The study clibsleft
measured that plan on a build VM (2026-12-27, atomos-build19): kbd 2.10.0's
legacy `de` keymap, which systemd's `kbd-model-map` pairs with the XKB
layout `de` first, types `@`, `[`, `]` and `\` on the keys of the German
u, o and a with diaeresis and of the sharp s (U+00FC, U+00F6, U+00E4,
U+00DF), has no dead acute accent and circumflex, types `#` for Shift+3
where the desktop types the section sign (U+00A7), and differs on 41
characters with AltGr; French differs on 7 keys
unshifted, 6 shifted and 38 with AltGr. A passphrase with an umlaut set in
Setup would be refused at the console. It asked the owner (F5) whether
kbd's own conversion of the XKB layouts or a program of atomos's own makes
the console's keymap, and (F4) whether time zones are compiled by IANA's
`zic` or by atomos itself.

## Decision

1. **Console keymaps are made at the build by kbd from the XKB layouts**
   (F5 (a)): kbd 2.10's official `--enable-xkb` converts each XKB layout,
   dead keys included, into a console keymap once, in the build, so that
   the console types exactly what the desktop's layout types. No legacy
   keymap of the same name stands in for a layout: the wrong console map
   must not ship, and a differential test holds every key of every layout
   to its XKB layout.
2. **They are loaded by `systemd-vconsole-setup`**, systemd's own loader,
   never by a loader of atomos's own beside systemd (D-20261223-0720:
   official switches and systemd's own facilities); which keymap
   `loadkeys` finds is proven on the image (`KEYMAP=xkb/<layout>`, or no
   legacy tree laid).
3. **`zic` is a tool of the build only** (F4 (a)): IANA's time zone
   compiler, built from IANA's signed tzcode, compiles the signed data in
   the build; nothing of `zic` is on an image, and no compiler of atomos's
   own replaces it.

## Consequences

- Every unit that takes what is typed at a console starts after the
  unit that loads the keymap, by an edge the unit builder writes from the
  program's walls (`atomos_modules::systemd::KEYMAP_LOADED`, the block
  consolekeymap): today console-setup's `keyboard-setup.service`, and with
  M24.21 `systemd-vconsole-setup.service` -- that one constant is the line
  the move changes. systemd's own console password agent already orders
  itself after `systemd-vconsole-setup.service`.
- A passphrase QEMU claim on the screen's console is to type characters
  that differ between kbd's legacy map and the XKB layout (U+00FC, U+00DF,
  U+00A7, an AltGr character, a dead key), proving on the image which table was
  loaded once M24.21 has landed; it waits for an agent on the screen of a
  machine whose kernel console is the serial line (roadmap M4.282).
- Perl does not come back into the build for one conversion kbd makes
  itself; the console and the desktop read one layout.

## Alternatives

- **kbd's legacy keymap of the layout's name** (M24.21 as first planned):
  measured wrong (Context); a hand list of better legacy names is refused
  too, as no legacy map equals the XKB layout and M24.21 forbids a list
  held by hand.
- **A converter and a loader of atomos's own** (F5 (b)): about eight days,
  and a second console stack beside systemd's, which D-20261223-0720 argues
  against.
- **console-setup's `ckbcomp` at the build**: brings Perl back into the
  build for a conversion kbd makes itself.
- **A TZif compiler of atomos's own** (F4 (b)): about ten days and upkeep at
  each of IANA's format changes, with `zic` kept as its oracle all the same;
  the image gains nothing.

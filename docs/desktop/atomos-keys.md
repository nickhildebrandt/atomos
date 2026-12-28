# Keys resolved once: `atomos_keys_v1`

**Version 1** (roadmap M22.488, block uikeysprotocol; the user interface
library's plan, [decision 0393](../decisions/0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md)).
Built on the recommended answer to the owner's question F6 (b) of that
plan -- keys resolved once, in the compositor -- which amends
[decision 0222](../decisions/0222-input-methods.md) once he confirms it;
until then 0222's record stands as written.

The protocol's XML is `crates/atomos-wayland-protocols/protocols/atomos-keys-v1.xml`,
pinned and generated as every protocol of the compositor's is
([the Wayland protocols' code](wayland-protocols.md)); the XML is the
protocol's specification, and this page says why it is as it is.

## What it is for

A GTK application read keys from `wl_keyboard` alone: it compiled the
seat's keymap with libxkbcommon and composed dead keys and compose
sequences itself (`GtkIMContextSimple`). The applications of atomos's own
user interface library read keys the compositor resolved and composed
once, for every client:

- no application compiles a keymap or links libxkbcommon;
- one composer serves the seat, so every application composes the same
  way, and a dead key never composes twice;
- a password field is composed by the one composer and nothing beside it
  (decision 0222's own requirement, R22.37, 0303; the desktop serves no
  input method since 2026-12-28, D-20261227-2016).

A client that does not bind the protocol reads `wl_keyboard` as before;
GTK's applications keep composing for themselves until they are ported.

## The protocol

| Interface | Requests | Events |
|---|---|---|
| `atomos_keys_v1` (global, every client) | `get_keyboard(id, wl_keyboard)`, `destroy` | -- |
| `atomos_keyboard_v1` | `destroy` | `key`, `composing` |

- **Beside `wl_keyboard`, never instead of it.** Each `key` event is sent
  immediately before the `wl_keyboard.key` of the same key, as
  `zwp_input_timestamps_v1` sends its timestamps: the serial, the time and
  whether the key went down stay `wl_keyboard`'s, so popups' grabs,
  activation tokens and every other use of a key's serial are untouched.
- **`key`**: the key's code; its **keysym** in the layout in effect (Caps
  Lock applied); its **Latin keysym**, which shortcuts match by, so that
  Ctrl+C is found on a Cyrillic or Greek layout (Qt's `lookupLatinKeysym`:
  the keysym itself where it is Latin-1, else the Latin-1 keysym of the
  same key at the same level in the first other layout that has one); the
  **modifiers in effect** and those the key **consumed**, by function --
  Shift, Caps Lock, Control, Alt, Num Lock, the fifth level, the logo key,
  the third level (AltGr), the bits of XKB's eight real modifiers in their
  fixed order, which the compositor's evdev keymaps map the functions to;
  the **handling**, `client` or `composer`; and the **text** the key types.
- **The text** is empty on a release (but Control's or Shift's that ends
  Unicode entry), where Control, Alt or the logo key in
  effect and not consumed make the key a shortcut, and where it would be a
  control character (Return, Tab, Backspace, Escape, Delete), which the
  client acts on by its keysym.
- **`handling`**: `client` -- the client types the text, where there is
  any, and acts on the key as its keysym and modifiers say; `composer` --
  the composer took the key (a dead key, the compose key, a key of a
  sequence or of Unicode entry, or the release of one), and the client
  types the text given and does nothing else with it.
- **`composing`**: the composition pending, as a field shows it in its
  preedit -- sent when it changes, before the key that changed it, or
  alone where it ended without a key.
- **No data from the client**: no request carries more than an object, so
  there is nothing for the compositor to parse and no fuzz target to have;
  the compositor interprets nothing an application sends (0113's line).

Modifier changes stay `wl_keyboard.modifiers`'; key repeat stays the
client's until the compositor repeats keys at `wl_seat` version 10
(decision 0116, M22.155), so the protocol carries no repeat flag. A client
repeats a key handled `client` by its keysym's own character -- never
`text`, which may hold what a composition left (`´q`) -- and repeats no
key handled `composer`.

## The composer

`atomos_compositor::input::composition`, one for the seat:

- **Dead keys and compose sequences** are libxkbcommon's, from the compose
  table of the session's locale (`LC_ALL`, else `LC_CTYPE`, else `LANG`):
  the locale's own table under `/usr/share/X11/locale` where it has one,
  else `en_US.UTF-8`'s, which `compose.dir` names for nearly every other
  UTF-8 locale (`el_CY.UTF-8` and `sr_ME.UTF-8`, for which it names a
  sibling's table, compose by `en_US.UTF-8`'s here). The compositor reads that file itself and hands libxkbcommon its
  bytes, so `$XCOMPOSEFILE`, `~/.XCompose` and `~/.config/XCompose` --
  which libxkbcommon's own lookup would read, and which any program of the
  person's can write -- are never parsed by C in the compositor, as 0222
  keeps a client's keymap from being compiled there. The file is found at
  start, where a missing or oversized one is said, and read and compiled
  at the first key handed to it, once; its text is kept with the table,
  since freeing a block that large leaves the C library keeping later
  buffers in a heap that never shrinks.
- **The preedit** is GTK's: a dead key as its spacing character (`^`, `´`,
  `¨`), the compose key as a middle dot where it is the only key, not the
  first, or one of several, every other key as its character, and Unicode
  entry as `u` and its digits.
- **A key that breaks a sequence** types what was pending and then its own
  text, so nothing typed is lost (a dead acute and q type `´q`), or, where
  it can begin a sequence of its own (a second dead key), begins it; Escape
  cancels a sequence, Backspace takes back its last key.
- **Unicode entry** is GTK 4's: Ctrl+Shift+U, hexadecimal digits -- a
  key's digit at any of its levels in any layout, as GTK's
  `canonical_hex_keyval` reads it, so Control and Shift may stay held --,
  Space, Return, or Control or Shift let go after a digit to type the
  character, Escape to cancel, Backspace to take back a digit; a digit
  past U+10FFFF and any other key are taken and do nothing.
- **A shortcut and a modifier pass the composer** and leave a sequence
  pending, as GTK's composer lets them.
- **The state is the seat's**: it starts anew where the keyboard's focus
  moves -- the session leaving the front of its seat too -- and where the
  layout changes -- told as an empty `composing` where something was
  pending and the client keeps the focus.

## No input method

The desktop speaks exactly 25 languages, none of which needs an input
method (D-20261227-2016), and has no screen keyboard in 1.0
(D-20261227-2253-8): the compositor's composer is the one composer of the
seat, and every key that reaches a client passes it. Until 2026-12-28 an
input method held the keyboard beside it, with a watchdog over its
answers (decision 0222 as first written); both left with it, and every
other script is still shown, only not typed.

## Tests

- `atomos-compositor`'s `tests/composition.rs`: every sequence of the
  locale's table gives its text (the table read as libxkbcommon keeps it),
  dead keys, the compose key, cancellation, a second dead key, Unicode
  entry -- its digits with Control and Shift held, its end by their
  release -- and its refusals, the table's lookup and its errors, and property tests that no
  key types a control character and that any character is entered by its
  code point.
- `atomos-compositor`'s `tests/keys.rs`: the session resolves and composes
  for a client of the protocol, before each `wl_keyboard.key`; the composer
  starts anew for the window the focus moves to, where the layout changes
  and where the session leaves the front of its seat.
- `atomos-compositor`'s `tests/text_input.rs`: a password field of
  either text-input version composed by the compositor alone; the Greek,
  Ukrainian and Bulgarian layouts typing their letters; and no client of
  any role offered a global of an input method or a virtual keyboard.
- `atomos-wayland`'s `tests/keys.rs`: the protocol's order, a keyboard that
  asked for nothing, the focused client alone, `keyboard_taken`, a
  released keyboard, and a text the wire cannot carry.
- `atomos-wayland`'s `tests/text_input.rs`: the text inputs' focus and
  committed state at either version, version 2's actions checked, and
  neither removed global offered.
- `input::keyboard`'s unit tests: keysyms, the modifiers in effect and
  consumed, shortcuts, control characters and the Latin keysym on a
  Cyrillic and a Greek layout.

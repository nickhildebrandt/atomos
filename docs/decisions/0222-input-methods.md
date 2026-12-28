# 0222 -- Input methods: text-input-v3, input-method-v2 and virtual-keyboard-v1 in the compositor, fcitx5 the input method

**Date:** 2026-12-21 · **Status:** amended; amended; accepted (the owner's yes to
input methods of 2026-12-18; roadmap M22.14) · **Paragraphs:** §3, §5, §7
· **Settled:** DQ-16 by [Q-616](../QUESTIONS.md) -- fcitx5, after a spike
of its Wayland front end, which this record holds -- and the coordinator's
word of 2026-12-21 that a password field switches to a plain keyboard by
default · **Amended 2026-12-22** (the independent review's fix round; the
owner's voice decisions of 2026-12-22, about 05:45): the compose key is
Menu with right Ctrl where the keyboards have no Menu key; the virtual
keyboard types only into the field the input method serves; one role
mechanism for the shell's components and the input method; the supervisor
clause widened to the input method (CONTRIBUTING §15.16) · **Amended by:** the owner's
decisions of 2026-12-26 (D-20261226-1638: the user interface library's
design and plan approved, text-input version 2 among them), carried on
2026-12-27 by block uitextinput2 (roadmap M22.490): text-input-v3 served at
version 2, what the input method's protocol cannot carry kept in the
compositor, and the input method's popups told where the field's cursor is

> **Amended 2026-12-27** (block uitextinput2, roadmap M22.490; the owner's
> approval of the user interface library's design and plan, D-20261226-1638,
> which [decision 0393](0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md)
> records, its design §2.3 serving text-input version 2): **the compositor
> serves text-input-v3 at version 2.** Of this record's two reasons for
> version 1, the first -- "GTK 4 speaks version 1" -- ended with the
> library, whose text field speaks version 2 for the input panel and for
> actions such as submit; a client that binds version 1, GTK 4 among them,
> is served as before, and version 2's requests on its text input are the
> protocol backend's error. The second stands, and decides what version 2
> does here: input-method-v2 can deliver none of version 2's additions to
> an input method, nor take them from one, so each is kept in the
> compositor:
>
> - **The actions a field offers** (`set_available_actions`) are checked
>   -- a whole number of actions, each named by version 2, none of them
>   `none` and none twice, else the protocol's `invalid_action` -- and not
>   kept, as nothing reads them yet. No `action` event is sent: only a
>   person's input panel could perform one.
> - **The input panel's show and hide** are hints the protocol lets a
>   compositor pass over, and are: there is no input panel (roadmap M22.13;
>   the on-screen keyboard is the owner's open question). Its carrier keeps
>   them, and the actions, with the panel that reads them.
> - **The cursor rectangle takes version 2's two steps:** a text input's
>   `commit` holds it aside, and the next commit of the focused surface
>   applies it, so that the popup moves in the frame the text does; a
>   committed enable or disable, and a move of the focus, drop it. A field
>   of version 1 applies it at its `commit`, as before.
> - **No language and no preedit hint is sent:** input-method-v2's preedit
>   carries a cursor and no style, it names no language, and a keyboard's
>   layout is not the language typed. A client shows a preedit without
>   hints in the plain style, as the protocol says.
> - **The content hints version 2 adds** (`on_screen_input_provided`,
>   `no_emoji`, `preedit_shown`) are kept and told to the input method
>   with the others; a sensitive field is withheld as before, whatever its
>   version.
>
> Beside it, **the input method's popups are told where the field's cursor
> is** (`zwp_input_popup_surface_v2.text_input_rectangle`): the field's
> cursor rectangle, exactly as its client said it in its surface's
> coordinates, moved into the coordinates of the popup by the origin the
> popup is placed at (`atomos_wayland::input_method::in_popup`), told at the
> activation and whenever that area changes; a cursor rectangle of a
> negative size is none. No popup is placed or drawn yet: that is M22.89,
> which constrains a popup to its output and hands `in_popup` the origin
> it places it at, so that placement and area stay one computation; until
> then the area is told for the unconstrained origin
> (`input_method::popup_origin`: the popup's top-left corner at the
> cursor's bottom-left). **No input method atomos ships uses the rectangle
> today:** fcitx5 runs without its classic interface and makes no popup.
> The candidates are given their place by 04-inputmethodstart (M22.89 and
> M22.90): the shell draws them through fcitx5's kimpanel, by the served
> field's applied cursor -- the rectangle this amendment keeps, in output
> coordinates -- which that block has the compositor hand the shell over
> `atomos_shell_v1` (the coordinator's ruling of 2026-12-27). The popup's
> rectangle is the protocol's answer for an input method that draws its
> own popup. The protocol's code is generated at version 2, the pin's
> `version` kept so that a later version 3 of the XML adds nothing
> unserved. · **Amended by:**
the owner's decisions of 2026-12-27 (D-20261227-2016: the desktop's 25
languages, all written left to right; D-20261227-2253-8: no screen
keyboard in 1.0) -- the input method leaves, text-input-v3 stays for a
field's sensitivity (the amendment of 2026-12-28 below)

> **Amended 2026-12-28** (block inputmethodout; roadmap M22.714): **no
> input method.** fcitx5, input-method-v2, virtual-keyboard-v1, the input
> method's role and its popups leave; **text-input-v3, version 1, stays**,
> read only for whether the field that takes text is sensitive, which
> decision 0303's item 7 keeps a copy from out of the clipboard history.
> The compose key stays as decided. Everything above the amendment at
> the end is the record as it was decided.

## Context

A person types more than a keyboard's keys say: a German types an e with a
circumflex (U+00EA) with a dead key and the ligature ae (U+00E6) with a
compose sequence; a Japanese, Chinese or Korean types through an input
method, which turns keys into text in a preedit before it commits it. On Wayland three protocols carry that:

- **text-input-v3** (`zwp_text_input_v3`): the field's client tells the
  compositor where text goes -- enabled or not, the text around the
  cursor, what the field is for -- and is handed preedit, commits and
  deletions;
- **input-method-v2** (`zwp_input_method_v2`): the input method is told the
  same of the field that has the focus, grabs the keyboard while a field
  is active, and commits text, preedit and deletions back;
- **virtual-keyboard-v1** (`zwp_virtual_keyboard_v1`): keys the input
  method holds and composes nothing from -- an arrow, a shortcut, a key of
  a field in a plain layout -- it types back as keys.

The compositor of decision 0116 served none of them (D-12 of the port
notes): a GTK 4 client composed dead keys and compose sequences itself,
with libxkbcommon's tables, and there was no way to type CJK text.

DQ-16 asked which input method the desktop carries, fcitx5 or IBus; Q-616
settled it as fcitx5, after a spike that shows its Wayland front end
speaks input-method-v2 and virtual-keyboard-v1. IBus's python3 and GTK 3
count against it on their own merits.

## Decision

**The compositor serves text-input-v3 at version 1 (version 2 since the
amendment of 2026-12-27, above), input-method-v2 and
virtual-keyboard-v1, each a module of `atomos-wayland`; the input method's
globals are seen only by the client the compositor made the input method;
a field that is a password, a PIN or otherwise sensitive never reaches it;
and fcitx5 is the input method.**

### The protocols, and what each holds

- **text-input-v3, version 1** (`atomos_wayland::text_input`; version 2
  since 2026-12-27, above). Version 2
  adds actions, the language and preedit hints, which input-method-v2 has
  no way to deliver to an input method; GTK 4 speaks version 1. A
  client's state is double-buffered as the protocol says, applied on
  `commit`, and each commit counted for the `done` serial. A text input
  whose surface the keyboard left is disabled and its state reset (the
  protocol's words for `leave`); its requests before the next `enter` are
  passed over, its commits only counted. One text input of the seat is
  enabled at a time: an enable while another is enabled is passed over.
  A change's cause holds for the one commit it was said for. The
  surrounding text is held to the protocol's 4000 bytes
  (`quota::SURROUNDING_TEXT_BYTES`), its cursor and anchor on character
  boundaries or the text is dropped; a client makes at most 16 text
  inputs (`quota::TEXT_INPUTS`). The active field is the enabled text
  input of the focused surface.
- **input-method-v2, version 1** (`atomos_wayland::input_method`). One
  input method a seat; a second is told `unavailable` and is inert. It is
  activated with the field's state -- surrounding text, change cause,
  content type, the last only where the purpose is one the protocol names
  -- deactivated when the field goes, and updated when it commits anew.
  Its commits apply only while it is active, and only where their serial
  is not older than the activation's `done`: one older was made for the
  field before, which the protocol's overview has the serial keep from the
  next field; one answering an older description of the same field
  applies, as the protocol's `commit` says. Its preedit is held to
  4000 bytes and a cursor inside a character is hidden (`Preedit::checked`,
  fuzzed by `check_text_input`). A keyboard grab is handed the seat's
  keymap and repeat rate; a popup surface takes the `InputPopup` role,
  eight at most (`quota::INPUT_POPUPS`), which go with the input method.
  Popups are not drawn yet (M22.89).
- **virtual-keyboard-v1, version 1** (`atomos_wayland::virtual_keyboard`).
  **Only the seat's keymap is taken**, byte for byte
  (`KeymapFile::is_held_by`: the size, the file asked what it is as a
  pool's file is, then read and compared) -- never compiled: the
  compositor would otherwise run XKB's parser, in C, on a program's input
  and hand the result to every client. A keyboard naming another keymap
  types nothing, and the compositor says so once. A key before any keymap
  is the protocol's `no_keymap` error. Only what a keyboard holds is
  released: fcitx5 types back the release of each key it composed with,
  whose press it kept, and a field is never handed a key going up it never
  saw go down. What a keyboard holds when it goes is released. A code
  above the kernel's last (`KEY_MAX`, 0x2ff) is no key, and types nothing:
  held, such codes would grow the seat's array of pressed keys past what
  one message carries.

### Who may be the input method

The input method's and the virtual keyboard's globals are visible only to
the client the compositor made the input method
(`Session::insert_client` with `ClientRole::InputMethod`, a connected
socket the compositor hands the program it starts, `ClientState::role`).
The roles are one mechanism: the shell's components are served on their
sockets in `ClientRole::ShellComponent` the same way, which the shell's own
global is to be shown by (R22.34). Any other client does not see
them in the registry, and a bind by name is the display's error (SE-16,
SE-17): an input method reads every key typed into every field, and a
virtual keyboard types into whatever has the focus. A role claimed by the
client -- a name, a unit seen through its cgroup or its peer credentials
-- is the client's to spoof (Q-540 (c)); a socket the compositor made is
not.

### Withheld fields

A field whose hint says `sensitive_data` or `hidden_text`, whose purpose is
`password` or `pin`, or whose purpose is one this compositor does not know
is not handed to the input method (SE-31, R22.37): the input method is
deactivated, and the keys go straight to the field's client even while the
input method holds the keyboard -- the plain keyboard of the seat's keymap,
whose dead keys and compose sequences the client composes itself. That is
the default; nothing turns it off.

### Keys

The compositor's own bindings come first. Then a key goes to the input
method's grab only while it serves an active field and grabs the keyboard,
and every other key to the focused client; a release goes where its press
went, so a field that changes between the two leaves no key held. Where
the input method let the keyboard go before a key it took came up, the
release is the field's client's, which holds the key where the input
method typed it back -- its virtual keyboard's own release will not come.
A client never hears a key go up that the seat does not hold for it. When
the session's keyboards are taken away, the input method is told every
key it took went up: it repeats a key it holds itself. The modifiers go to
the grab while it serves a field, else to the client. The virtual
keyboard's presses and modifiers go to the focused client only while keys
go to the input method -- it serves an active field that is not sensitive,
and grabs the keyboard; its releases go through always, where the client
holds the key (below).

### The threat model

The input method parses text no one checked -- a field's surrounding text,
and with M22.89 the dictionaries and engines of three languages -- so the
compositor holds it to what an input method needs, and a compromised one
to as little as that allows:

- it reads the keys typed into a field it serves, and never those of a
  password, a PIN or a sensitive field (above), nor any key while no field
  takes text: then the keys go to the focused client, not the grab;
- it commits text, preedit and deletions into the field it serves, and
  only while it is active for it (the serial window of the protocols
  above);
- its virtual keyboard types keys and modifiers into the focused client
  only while keys go to it -- the field it serves active and not sensitive,
  and the keyboard grabbed -- which is when an input method types back the
  keys it does not take, as fcitx5 does (the oracle). Never into a password
  field, never into a client with no field enabled -- a terminal's window,
  where `curl ...|sh` and Enter would run -- and never after it let the
  keyboard go. A release goes through always, so that no key the client
  heard go down stays held; the seat passes over a release of a key it
  does not hold for the client.

What stays: while it serves a field, a compromised input method types what
it likes into that field's client, as its commits could, and the keys it
types back are keys, not text, so a client that runs a field's line on
Enter runs it. That is the input method's function, not a gap of the
compositor; confining the program itself (M22.90) is the other half. An
on-screen keyboard (M22.13), which types without a field, gets a role of
its own.

### The compose key

`keyboard: de` writes no XKB option (Q-088; `docs/modules/keyboard.md`).
A German keyboard has dead keys, but no compose key unless one is named:
Right Alt is AltGr (`@`, `{` and the euro sign), Caps Lock locks
capitals, and Super is the shell's. The desktop's compositor adds a
compose key to the machine's options (`input::layout::ComposeKey`), chosen
in this order (the owner, 2026-12-22):

1. **The machine's own choice.** Options that name a compose key already
   (`compose:ralt`, ...) win: where the per-hardware profile (Q-340) and
   the person's choice in Settings (M22.18) are to name one, both as
   M22.151 writes them.
2. **The keyboards' keys.** Else the compositor reads, as it compiles its
   keymap, the keys every input device under `/sys/class/input` says it has
   (`input::capabilities`, the kernel's `EV_KEY` bitmap): **`compose:menu`**
   -- the Menu key composes, whose other use, a context menu, Shift+F10
   keeps -- unless keyboards are among the devices and none has the Menu
   key (`KEY_COMPOSE`); then **`compose:rctrl`**, right Ctrl, which a
   laptop without a Menu key has, while left Ctrl stays Control. A
   keyboard is a device with every key from Escape to D, as udev decides
   `ID_INPUT_KEYBOARD`. A machine with no keyboard yet keeps Menu. The keymap
   is the seat's for the session (`atomos-wayland`'s seat), so a keyboard
   plugged in later changes it at the next session.

The kernel's bitmap says what the driver lists, not what is printed on
the keys: an AT keyboard (`atkbd`), which most laptops' built-in keyboards
are, lists every key its scancode set can send, Menu among them, and so do
most USB keyboards, whose report descriptors name the whole range of
keyboard usages. A keyboard that says it has no Menu key has none; one that
says it has one may not, which is why the profile comes first.

Where the machine's options give the chosen key another use already, each
option by its name -- on Menu a layout switch (`grp:menu_toggle`), a level
(`lv3:menu_switch`), Control (`ctrl:menu_rctrl`) or Super
(`altwin:menu`); on right Ctrl a layout switch (`grp:rctrl_toggle`), a
level (`lv3:switch`), Alt or the Windows key (`ctrl:swap_rwin_rctl`) or a
Korean key -- no compose key is added: the owner's choice wins. An option
that only adds the key's function to another key, `caps:menu` or
`ctrl:ralt_rctrl`, leaves the key free. `/etc/default/keyboard` stays as
written, as the console has no compose.

### fcitx5: the spike

Debian trixie's fcitx5 5.1.12 was asked, not assumed:

1. **Its Wayland front end speaks both protocols.** `fcitx5-modules`'
   `libwaylandim.so` binds `zwp_input_method_manager_v2`, takes the
   keyboard grab and makes input popup surfaces, and binds
   `zwp_virtual_keyboard_manager_v1`; its `libwayland.so` honours
   `WAYLAND_SOCKET`, so the compositor can hand it a socket of the input
   method's role.
2. **It runs on this compositor's code.** Started over such a socket with
   its Wayland front end and its keyboard engine alone (`fcitx5
   --disable=all --enable=wayland,waylandim,keyboard`), on a German keymap
   with the compose key, it came, grabbed the keyboard, handed its virtual
   keyboard the seat's keymap byte for byte, typed an a and the umlaut's
   key back as keys, and committed U+00EA (dead circumflex, e), U+00E1
   (dead acute, a) and U+00E6 (compose, a, e), each after its preedit.
   That run is an oracle test now (`fcitx5_composes_dead_keys_and_a_compose_sequence_over_the_input_method`
   in `atomos-wayland/tests/text_input.rs`), fcitx5 pinned in
   `ci/oracles/packages` (decision 0077). It also showed the release of a
   consumed key typed back, which the virtual keyboard now drops, and that
   fcitx5's commits carry the count of `done` events it heard, which the
   serial rule above holds to.
3. **Its closure is small, with neither python3 nor GTK 3.** On top of an
   image with GTK 4, libadwaita and the user's D-Bus session (`apt-get -s`
   against an empty status): fcitx5 adds 28 packages and about 33 MiB --
   its own libraries and data, libxkbcommon-x11, ten xcb libraries for its
   X11 addons, hunspell, enchant and aspell for its spell addon, and
   `dictionaries-common`, which pulls `libtext-iconv-perl` and `perl-base`.
   IBus with `ibus-wayland` adds 51 packages and about 225 MiB: python3
   3.13, GTK 3 and its introspection, dconf and librsvg among them. GTK 4
   speaks text-input-v3 itself, so `fcitx5-frontend-gtk4` is not needed.
   IBus 1.5.32 serves input-method-v2 too (`ibus-wayland`), but draws its
   candidates in a GTK 3 panel.

### Generated protocol code

The three protocols' code is generated by atomos's own generator and
checked in, as every protocol of the compositor's is
([the Wayland protocols' code](../desktop/wayland-protocols.md), M22.74):
text-input-v3 from the pinned wayland-protocols release, input-method-v2
and virtual-keyboard-v1 from the pinned wlroots release, which carries the
input method's protocols that no Wayland release does -- its signed
tarball verified by the update as the Wayland projects' are, by the same
key. text-input-v3 is pinned at **version 1** (**version 2** since
2026-12-27, above), the version served (above):
the generator leaves out what a newer version adds, so no request the
compositor never serves is an arm it must answer (the coordinator's
decision of 2026-12-22); until 2026-12-27 that was version 2's. No macro
of this block generates protocol code.

## What waits, by row

- **M22.88**: the QEMU acceptance on the desktop machine's image: umlauts,
  dead keys and a compose sequence typed into the Text Editor, on the
  machine's own keyboard path. It needs the desktop image's acceptance
  harness. Until then the same paths are tested on the build machines:
  `tests/gtk.rs` types umlauts, dead keys and a compose sequence into a
  GTK 4 entry on the German layout, and an input method's CJK commit into
  a field while a password field withholds every key.
- **M22.89**: the input method's candidate popups drawn and placed by the
  field's cursor rectangle (`text_input_rectangle`), the CJK engines
  (fcitx5-chinese-addons, fcitx5-anthy or -mozc, fcitx5-hangul) chosen and
  pinned, and the panel's indicator in the top bar.
- **M22.90**: fcitx5 started by the shell's supervisor in the input-method
  role -- a socket served in `ClientRole::InputMethod` -- with its profile
  and addons written by the desktop module (`--disable=all
  --enable=wayland,waylandim,keyboard` and the CJK engines; no X11, D-Bus
  front ends, spell or clipboard addons), confined like an app without
  network, its packages in the desktop image without the spell addon's
  perl chain. Starting it is CONTRIBUTING §15.16 as widened by the owner
  ([Q-551](../QUESTIONS.md)) on 2026-12-22, about 05:45 ("the session supervisor starts the
  input-method frontend", as it starts the shell): one program,
  `/usr/bin/fcitx5`, by its absolute path, its sockets handed by file
  descriptor, its environment written whole, no network.
- **M22.151**: the compose key from the per-hardware profile (Q-340) --
  a keyboard that lists a Menu key it does not have, named by the machine's
  hardware -- and from the person's choice in Settings' keyboard page
  (M22.18), both as the options' `compose:` key, which the compositor takes
  first.

## Alternatives considered

- **IBus.** Settled against by Q-616: python3 and GTK 3 in the session for
  the engine and its panel, four times fcitx5's closure.
- **Composing in the compositor.** libxkbcommon's compose tables in the
  compositor would serve dead keys and compose without an input method,
  but GTK already composes them itself, and CJK needs an input method
  anyway: two composers for one keyboard.
- **Recognising the input method by its unit.** A cgroup path or peer
  credentials are the client's to arrange (Q-540 (c)); the role socket is
  the compositor's own.
- **Compiling a virtual keyboard's keymap.** It would let an input method
  type in another layout, at the cost of XKB's C parser on a program's
  bytes; fcitx5 hands back the seat's keymap, so nothing needs it.

## Consequences

- `atomos-wayland` gains `text_input`, `input_method` and
  `virtual_keyboard`, with protocol tests (`tests/text_input.rs`), a
  property test of the surrounding text, the fuzz target
  `check_text_input`, and the fcitx5 oracle.
- `atomos-compositor` routes keys, modifiers and focus through them
  (`desktop/input_method.rs`), with tests of the routing against a stub
  input method (`tests/text_input.rs`) and the GTK tests above.
- The desktop's keymap carries `compose:menu`, or `compose:rctrl` where
  the machine's keyboards have no Menu key; the console's carries
  neither.

## Amendment (2026-12-28, block inputmethodout): the input method leaves, text input stays for a field's sensitivity

The owner fixed the desktop's languages on 2026-12-27 at 20:16
(D-20261227-2016): exactly 25, every one written left to right and typed
with a keyboard layout, dead keys and compose. He was told before he chose
that the typing aids for Arabic, Hebrew, Chinese, Japanese, Korean, Indian
and African languages fall away, and that every script is still shown
right. At 22:53 the same day the screen keyboard left 1.0
(D-20261227-2253-8, replacing D-20261227-1526-27). Nothing of the
desktop's then needs an input method, and what this record built for one
leaves:

- **fcitx5 is no input method of atomos's.** Its spike's oracle
  (`fcitx5_composes_dead_keys_and_a_compose_sequence_over_the_input_method`),
  its packages in `ci/oracles/packages` and its group in `ci/oracles.tsv`
  are removed. DQ-16's answer (Q-616) has nothing left to choose, and the
  supervisor clause's widening to the input method's front end (Q-551,
  never built) nothing to start. M22.89 (popups, CJK engines, the
  indicator), M22.90 (fcitx5's start), M22.301 (the input method told the
  newest field) and M22.510 (fcitx5 paired with the library's field) are
  dropped. `ci/oracles/packages.lock` keeps fcitx5's packages until the
  pin runs again (CONTRIBUTING's oracles paragraph: the lock records no
  package as asked for, M0.462).
- **input-method-v2 and virtual-keyboard-v1 are not served.**
  `atomos_wayland::input_method` and `virtual_keyboard`, the compositor's
  routing of keys to an input method (`desktop::input_method`), the
  surface role of its popups (`Role::InputPopup`), the role
  `ShellRole::InputMethod` and the privileges `InputMethod` and
  `VirtualKeyboard` are removed, with the protocols' generated code and
  XML, the wlroots release they were pinned from and its key: the update
  of the protocols takes the Wayland projects' releases alone. A key goes
  to the client with the keyboard's focus, its release with it, the
  modifiers too, as before this record (decision 0116).
- **text-input-v3, version 1, stays, for one reader.** Whether the field
  that takes text is a password's, a PIN's, hidden or sensitive text's,
  or of a purpose the version does not name (`TextState::is_sensitive`)
  is what decision 0303's item 7 asks before a copy is offered to the
  clipboard history, and what the queued block of D-20261227-2253-3
  (03-secretselectionend) asks of the primary selection. The compositor
  tells each text input where the keyboard's focus is, keeps of a field
  only whether it is enabled and its content type, one enabled at a time,
  and sends no text: no preedit, commit, deletion or `done`. The text
  around a field's cursor, why it changed and where the cursor is are an
  input method's to read, and are taken and kept nowhere, which retires
  `quota::SURROUNDING_TEXT_BYTES` and the fuzz target `check_text_input`.
  Version 2 adds actions, a language and preedit hints, which serve an
  input method or a screen keyboard alone, and is not served (roadmap
  M22.490 dropped).
- **What stays as it was.** The compose key (Menu, or right Ctrl where the
  keyboards have no Menu key, the machine's own `compose:` option first;
  M22.151); the keyboard layouts of every country libxkbcommon knows;
  dead keys and compose sequences, composed by each GTK client with its
  own compose tables (`GtkIMContextSimple`, which takes the compose key's
  `Multi_key`), and for the own user interface library by the
  compositor's composer (roadmap M22.488); the emoji chooser, a component
  of the library inside the app (04-uiediting3), which needs no protocol;
  M22.88's acceptance of umlauts, dead keys and a compose sequence in the
  Text Editor, without fcitx5.
- **"Withheld fields", "The threat model" and the input method's role**
  above describe an input method no image carries; they are kept as the
  record of what was decided. Should a screen keyboard or an input method
  come after 1.0, its protocols, role and confinement are decided anew
  then: nothing of this record is reserved for it.


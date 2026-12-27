# 0442 -- fcitx5's answer to a key press

**Date:** 2026-12-26
**Question:** The compositor's watchdog over the input method
(`atomos_compositor::desktop::INPUT_METHOD_ANSWER_BOUND_US`, roadmap
M22.488, [the protocol's page](../desktop/atomos-keys.md)) passes over an
input method that answers a press it was handed by no request -- no
commit and no key typed back -- within a bound, and sends the key
to the field without it. Does fcitx5, the desktop's input method (decision
0222), answer every press it is handed, a dead key's and the compose key's
too, and how soon -- so that the bound lies far above its answers and a
working input method is never passed over? And (added 2026-12-27, the
coordinator's ruling on the block's first review) does it answer its
trigger key, Ctrl+Space, and with what time does it type a key back --
the time a late answer is known by?
**Answer:** **Every press, within one turn of the test's world: under
10.3 ms.** fcitx5 5.1.12 with its keyboard engine answered all 450 presses
of 50 rounds -- plain letters by typing them back, a dead key and the
compose key by their preedit, the key that ends a sequence by its commit --
and each answer was there at the first turn after the press, 10.09 to
10.22 ms later; the turn, 10 ms of waiting and a read of the socket, is
the measurement's resolution, so each answer came sooner.
**Its trigger key by nothing** (2026-12-27): fcitx5 took Ctrl+Space in
each of 10 rounds -- it did not type Space back -- and committed nothing
within 30 s. **Every key typed back carried the time it was handed**: 20
of 20.
**Consequence:** the bound stays **500 ms**: about fifty times the
slowest answer measured, which leaves room for an engine slower than the
keyboard engine (a CJK engine's dictionary) and a machine slower and
busier than a build VM, and still ends a stall within half a second, well
below the second after which typing is felt to hang. Every press of a
text key, a dead key's and the compose key's included, was answered; the
trigger key, a hotkey, was taken without a word -- so the bound does not
run for a press that may be the input method's own hotkey (a shortcut, or
a key input methods switch by), which waits for the next key's answer or
bound instead. A late typed-back key is known by the time it was handed
with, as fcitx5 types every key back.

---

## Input and hardware

- **Hardware:** `atomos-build14`, a 64-vCPU Azure Spot VM with an AMD EPYC
  9V45, Debian 13's cloud kernel `6.12.122+deb13-cloud-amd64`; its load
  average 27.3 at the start and 33.0 at the end, on 64 cores (other lanes'
  builds).
- **The program:** fcitx5 5.1.12-2 and its modules, Debian's packages as
  `ci/oracles/packages.lock` pins them, laid out by
  `cargo xtask oracles lay` and started as the oracle test starts it
  (`fcitx5 --disable=all --enable=wayland,waylandim,keyboard`, its profile
  one group with the German keyboard engine, in namespaces of the test's
  own).
- **The compositor:** `atomos-wayland`'s test world (`common::typist`),
  serving the input method v2 and virtual keyboard globals over a real
  socket, a German keymap with the compose key on the Menu key.

## Command

On the block's tree (uikeysprotocol, base develop e3399e6b4a), through
`vm-run.sh`, which chose `atomos-build14`:

```sh
laid=$(nice -n 19 timeout 1200 cargo xtask oracles lay 2>/dev/null | tail -1)
ATOMOS_ORACLES=$laid nice -n 19 timeout 1800 cargo test --locked -p atomos-wayland \
    --test text_input -- --ignored --nocapture --test-threads 1 fcitx5_
```

The measurement is `fcitx5_answers_each_press_it_is_handed_and_how_soon`
in `crates/atomos-wayland/tests/text_input.rs`: fcitx5 active for a field
and holding the keyboard, each key of the oracle's sequence -- a, the a
with an umlaut, the dead circumflex and e, the dead acute and a, the
compose key, a and e (codes 30, 40, 41, 18, 13, 30, 127, 30, 18) -- pressed
alone, the world turned every 10 ms until fcitx5 sent any request or an
answer's bound passed (`Timeout::Answer`, 30 s); then its release, and where fcitx5 typed the press back,
the world turned until the release was typed back too, so that no answer is
counted for the next press. Fifty rounds.

The trigger key and the time of a key typed back are
`fcitx5_s_answer_to_its_trigger_key_and_the_time_it_types_a_key_back_with`
in the same file, run by the same command on 2026-12-27 through
`vm-run.sh`, which chose `atomos-build15` (Debian 13's cloud kernel
`6.12.122+deb13-cloud-amd64`, 64 vCPU, load average 37.9 at the end):
fcitx5 with two keyboards in its group, German and US, the US one in use,
so that Ctrl+Space switches between them; each of 10 rounds presses
Control and tells its modifiers, presses Space, and waits for an answer to
Space -- a commit, or Space typed back -- for `Timeout::Answer` (30 s,
sixty times the bound); lets both go; then presses and releases A, waits
for each to be typed back, and compares the typed-back key's time with the
time it was handed. What fcitx5 answers Control with -- its modifiers, said
once a round -- is no answer to Space.

## Raw numbers

| Key (code) | Presses | Answered | Median | Slowest |
| --- | --- | --- | --- | --- |
| e (18) | 100 | 100 | 10.099 ms | 10.186 ms |
| a (30) | 150 | 150 | 10.097 ms | 10.218 ms |
| a with an umlaut (40) | 50 | 50 | 10.093 ms | 10.114 ms |
| dead acute (13) | 50 | 50 | 10.097 ms | 10.134 ms |
| dead circumflex (41) | 50 | 50 | 10.096 ms | 10.164 ms |
| compose (127) | 50 | 50 | 10.097 ms | 10.181 ms |

| Key | Presses | Answered within 30 s | Commits | Space typed back | Modifiers said meanwhile |
| --- | --- | --- | --- | --- | --- |
| Ctrl+Space (57 with Control) | 10 | 0 | 0 | 0 | 10 (Control's) |

| Key typed back | Keys | With the time it was handed |
| --- | --- | --- |
| A (30), press and release | 20 | 20 |

The fifty rounds of the first table, run again in the same run on
`atomos-build15`: every press answered, the slowest 10.26 ms. A first run
of the trigger key's measurement (`atomos-build2`, 20 rounds, a 2 s
window) gave the same: none of 20 answered, 40 of 40 keys typed back with
their time.

The run's log is kept with the block's report
(`uikeysprotocol-fcitx5-answers-run1.log` in the offload logs); the
oracle test `fcitx5_composes_dead_keys_and_a_compose_sequence_over_the_input_method`
passed in the same run; the trigger key's runs are
`uikeysprotocol-fcitx5-trigger-run2.log` and
`uikeysprotocol-fcitx5-trigger-run5.log`.

## What it does not measure

- **Finer than the turn.** Every answer lies below the first turn; how far
  below is not resolved. The bound is fifty turns, so the resolution does
  not reach the conclusion.
- **Other engines.** Only the keyboard engine was asked; a CJK engine's
  answer, which looks up a dictionary, is the reason for the bound's room.
  Measure it again with that engine once the desktop ships one.
- **The person's machine.** A build VM under a moderate load; the test
  laptop's time is the effect stage's to take.
- **fcitx5's other hotkeys.** Only Ctrl+Space was pressed, in a group of
  two keyboards; `Zenkaku_Hankaku` and `Hangul`, its trigger keys on
  Japanese and Korean keyboards, its other hotkeys (switching the group,
  enumerating its input methods), and a CJK engine switched on and off
  were not. With its user interface modules on -- off here
  (`--disable=all`) -- it may show a popup of the input method switched to,
  a surface of its own and no answer the watchdog reads.
- **Another input method's times.** That a typed-back key carries the
  time it was handed is fcitx5's way, measured here; the protocol does not
  ask it.

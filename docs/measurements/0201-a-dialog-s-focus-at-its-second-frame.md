# 0201 -- A dialog's focus at its second frame: the narrow preferences picture

**Date:** 2026-12-22
**Question:** QA's line C (top 9423debbf) failed the System Monitor's
`the_preferences_fit_the_smallest_window` in 2 of 4 runs, each time with
"narrow: the widget differs from tests/golden/preferences/narrow.png in 432
pixel(s), by up to 20 in a channel". Two discrete states, not noise: what
differs between them, what decides which one a run draws, and does a wait
for that event make the picture the same in every run, plain and under
coverage?
**Answer:** **The difference is a text selection, and the test decided it
by racing the dialog's own opening.**
- In the failing state, the update interval's spin row shows its text
  "1.00" selected: a 30 by 16 pixel patch drawn grey (235) instead of white
  (255).
- An `AdwDialog` opens its sheet and takes the focus only on the second
  frame after it is mapped. The test resized the window to 360 by 294 once
  the main loop had fallen quiet, which frames are not part of. A resize
  that reaches the dialog before that frame makes it open as a bottom
  sheet, which passes the focus through the spin row's text; the text
  selects itself on focus.
- Forced, by resizing at once, the failing state comes in 20 of 20 rounds.
  Waiting for the dialog to hold the focus before the resize gives 0 of 20
  rounds, and 0 of 40 runs, 20 of them plain and 20 instrumented for
  coverage.

All runs are on atomos-build: 64 processors (AMD EPYC 9V45), kernel
6.12.122+deb13-cloud-amd64. The libraries are libadwaita 1.7.6
(`libadwaita-1-0` 1.7.6-1~deb13u1) and GTK 4.18.6 (`libgtk-4-1`
4.18.6+ds-2), in the desktop test harness's headless Weston.

## 1. The two states

A scratch copy of the test drew the narrow preferences 12 times in one
process, each in a new window, and kept every picture and its difference
from the golden. Three processes ran it, 36 pictures in all:
- 26 were the golden;
- 10 differed in exactly 432 pixels, by up to 20.

Every differing pixel lies in one rectangle, x 218-247 and y 159-174: the
text of the "Update Interval in Seconds" spin row. It is white (255) in the
golden and grey (235) in the other state. The text "1.00" is drawn
selected, in the selection colour of a window without the keyboard's focus.
No other pixel differs.

The same scratch test then logged, after each picture:
- the window's focus widget;
- each `GtkText`'s focus and selection;
- every change of the window's `focus-widget`, marked where the dialog had
  been presented (after `settled()`) and where `layout::fits` had resized
  the window.

| State | Focus at the end | "1.00" selected | Focus changes after presenting |
|---|---|---|---|
| golden | `AdwViewSwitcherButton` | no | none until the resize; during it, the view switcher's button |
| 432 px | `AdwActionRow` | (0, 4) | none until the resize; during it, `AdwGizmo<AdwBottomSheet>`, none, the gizmo again, `GtkText<GtkSpinButton>`, `AdwActionRow<GtkListBox>` |

In both states the dialog held no focus when `settled()` returned: it had
not opened yet.

## 2. The cause, read in libadwaita's source

libadwaita 1.7.6, `src/adw-dialog.c`, as served by gitlab.gnome.org on
2026-12-22:
- A dialog presented over a window installs a tick callback at its first
  map. On the second tick (lines ~195-220) the callback opens the bottom
  sheet or the floating sheet, whichever the dialog is then, and calls
  `gtk_widget_grab_focus` on the dialog. Before that frame the dialog holds
  no focus.
- When the window's size changes the dialog between floating and bottom
  sheet, it builds the new sheet. If the dialog already held the focus, it
  gives the focus back to the same widget (the `if (focus)
  gtk_widget_grab_focus (focus)` at the end of the switch, line ~560).

So the order of two events decides the picture:
- **The second tick comes first:** the floating sheet opens, and the focus
  goes to its first focusable widget, the view switcher's button. The
  resize turns the sheet into a bottom sheet and restores that focus. This
  is the golden.
- **The resize comes first:** the dialog is a bottom sheet when its second
  tick comes. The bottom sheet opens, takes the focus on its sheet, and
  passes it on to its content: through the spin row's `GtkText`, which
  selects all of itself on focus (`gtk-entry-select-on-focus`), to the
  row. The selection stays and is drawn.

The test presented the dialog, waited for `settled()` (the main loop
without work), and resized. A frame clock's ticks are not main-loop work,
so whether the dialog's second tick had come was chance.

The app does nothing at random. A person who opens the preferences in an
already narrow window meets a bottom sheet, and in that case the spin row's
text is selected each time, the same way. It is GTK's and libadwaita's own
behaviour, not the System Monitor's.

## 3. Forced

The scratch test, at 9423debbf's test code, drew the narrow preferences 20
times in one process each way:

| Before the resize to 360 by 294 | Rounds | 432 px | Golden |
|---|---|---|---|
| (a) nothing: resized at once after `present` | 20 | **20** | 0 |
| (b) `settled()`: the test's old order | 20 | 0 | 20 |
| (c) `picture::dialog_opened`: the mend | 20 | 0 | 20 |

A resize before the dialog's second tick gives the failing state every
time. The test's old order only usually came after that tick: 10 of 36
pictures failed in the loop of section 1. As separate runs on the same VM it
failed 1 of 20 plain (exactly 432 pixels) and 0 of 20 instrumented; QA's
line C failed 2 of 4.

## 4. The mend

The test waits for the event that ends the dialog's opening, not for
quiet:
- `atomos_desktop_testkit::picture::dialog_opened(dialog)` runs the main
  loop until the dialog holds its window's focus, the focus widget being
  the dialog or inside it, within `Timeout::Answer`.
- `dialog_opened_within` is the same within a given bound. Where the
  dialog has not opened in time, it returns `Error::Unopened`, "the dialog
  did not open within ...: it never took the focus".
- The System Monitor's `shown_preferences` presents the preferences and
  waits on it before anything else happens to the window.

The kit's own tests (`tests/display.rs`):
- `a_dialog_is_open_once_it_holds_the_focus`: a dialog just presented holds
  no focus, and after `dialog_opened` it does.
- `a_dialog_given_no_time_has_not_opened`: no time gives `Unopened` and its
  sentence.

Not chosen:
- Presenting the preferences in an already narrow window. The picture
  would then be the bottom sheet with the text selected, deterministic too,
  but it would test another path than the one the golden shows, and change
  the golden.
- A wait of a fixed number of frames. That would hold the test to
  libadwaita's tick count, not to what the tick does.
- A looser tolerance. The 432 pixels are a real difference of state.

## 5. The proof

On atomos-build, from a checkout with the mend, run one after another:

```
cargo test -p atomos-desktop-testkit --test display        # 24 passed
cargo test -p atomos-system-monitor --test window          # 123 passed, 1 ignored
for i in $(seq 1 20); do
  cargo test -q -p atomos-system-monitor --test window -- the_preferences_fit_the_smallest_window
done                                                        # 20 of 20 passed
eval "$(cargo llvm-cov show-env --export-prefix)"
export CARGO_TARGET_DIR=$CARGO_TARGET_DIR/narrow-coverage CARGO_LLVM_COV_TARGET_DIR=$CARGO_TARGET_DIR/narrow-coverage
for i in $(seq 1 20); do
  cargo test -q -p atomos-system-monitor --test window -- the_preferences_fit_the_smallest_window
done                                                        # 20 of 20 passed
```

The same loops without the mend: 19 of 20 plain, 20 of 20 instrumented.

Not measured here, only read: the other `AdwDialog`s the window tests draw
are taken at the size they were presented in, with no change of the window
in between. The race needs such a change between presenting a dialog and
its second frame. A test that makes one waits on `dialog_opened` first.

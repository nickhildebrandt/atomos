# 0377 -- The Archive Manager's window crash: GTK's icon cache, and GTK's path bar read after it is gone

**Date:** 2026-12-25
**Question:** The Archive Manager's window test target ended with signal
11 while `the_archive_is_saved_as_another_type` ran (consolekept's stage
2, coverage, 2026-12-25 02:41), and once before while
`a_new_archive_is_named_checked_and_started` ran (depmodelbuild's stage 2,
2026-12-22 14:14). Is the crash ours -- a widget or controller used after
it went, a dialog closed during its own signal, a callback after the
window is gone -- or GTK's, how often does it come, and which other
windows meet it?
**Answer:** **GTK's. No code of ours runs between the window being shown
and the fault, and a second defect of GTK's stands beside it.**

**Not reproducible:** the gate's capture of section 1 and the coordinator's
capture folder read in sections 3 and 4 were not kept with this record.

The runs' outputs, the eight logs of section 5's helper change, and the cores
with their programs and gdb's transcripts (47 MB) are not in the repository:
they name the build machines' account and its home. The figures and stacks
below are quoted from them and from the captures above.

1. **The crash captured is GTK's icon-cache race** (roadmap M0.318,
   GNOME/gtk#8654). The critical just before the signal carries its own
   stack (the desktop testkit's log writer, M0.219; section 1):
   - the test shows a new window (`present`);
   - GTK's style and icon helpers look up an icon through
     `gtk_icon_theme_lookup_by_gicon` and `gtk_icon_theme_lookup_icon`;
   - `g_object_ref` is taken on an icon already finalized (`object_ref:
     assertion '!object_already_finalized' failed`);
   - then signal 11.

   This is the main thread's half of the pair that foldi proved from cores
   in the shell's and the Text Editor's window targets. Every such
   critical with a stack in the gate logs and their kept evidence is this
   one (section 4): ten runs, of the shell, the Clocks and the Archive
   Manager.
2. **Not met again in 1,800 runs** (section 2):
   - 300 plain and 300 coverage runs of the whole target, eight at once;
   - 600 coverage runs 24 at once, on all 64 processors and on eight of
     them, with `G_DEBUG=fatal-criticals`;
   - 0 signals 11 in all of them, and 0 icon-cache criticals in the 1,200
     runs that would have stopped at one.

   No rate is claimed, and each bound holds only for its own
   configuration (95 %, the rule of three). The whole target, the test
   that crashed among its tests, ran 600 times: about one in 200 runs. The
   1,200 runs that stop at a critical skipped six tests, the crashed one
   among them: about one in 400 runs of the other 50.
3. **A second defect of GTK's, in nearly every run** (section 3, roadmap
   M0.419). `GtkPathBar` holds its path bar without a reference, and its
   cancelled answer removes buttons it never put in its box:
   - **The chooser closed meanwhile:** the answer reads the finalized path
     bar and passes a field of the freed object to `gtk_box_remove`. GTK
     says `gtk_box_remove: assertion 'GTK_IS_BOX (box)' failed`, once a
     button. Within the Archive Manager's window target, it stands in 185
     of the 189 gate logs of 2026-12-24/25 that ran the target to its end.
   - **A second folder replaced the first:** the box is alive, and the
     buttons are not its children. GTK says `gtk_box_remove: assertion
     'gtk_widget_get_parent (child) == (GtkWidget *)box' failed`.

   The same code is on GTK's main branch of 2026-12-22.
4. **The crash of 2026-12-22 has the same form as point 1, unproven.**
   That test logged five path-bar criticals. 0.6 s later, with only GTK's
   label-measuring warnings between, came an `object_ref` critical
   without a stack (the testkit's writer came later), then signal 11. Section 3's critical
   cannot be that `object_ref`: `gtk_box_remove`'s refusal takes no
   reference.
5. **A test's own critical** (section 5, roadmap M0.420). The
   context-menu test emits `key-pressed` by name into the path bar's
   search-capture controller. GTK is asked to forward a key with no event
   under way and says `gtk_event_controller_key_forward: assertion
   'controller->current_event != NULL' failed`. Nothing crashes, but a run
   with fatal criticals stops there.

Nothing is mended in GTK:
- official releases only, no patch (the owner, D-20261223-0206);
- the icon-cache race waits for GTK's own mend (the owner, 2026-12-24
  14:13).

The Archive Manager uses no part of GTK's API wrongly here: its dialogs
are `GtkFileDialog`, and its icons come from GTK's own lookups. Develop
holds no mend for either defect: the earlier flake round (flakes4,
measurement 0210) mended the Camera's crash, not this target's.

What this block changes: the testkit's harness now passes `G_DEBUG` to
its tests' process. A run can then stop at the first critical, with every
thread as the critical found it. Runs c3 and c4 needed it, and so did
every core of sections 3 and 5. Before, foldi had to patch it in on a VM.

## 1. The capture

`consolekept-foreign-archive-manager-sigsegv-coverage-20261225T025905.log`
(the coordinator's capture), lines 1893-2059. The critical's stack runs
from frame 0 to frame 103, and GTK's own frames are unnamed (the gate has
no debug symbols):

```text
the_archive_is_saved_as_another_type ...
GLib-GObject-CRITICAL **: 02:41:17.705: object_ref: assertion '!object_already_finalized' failed, logged from:
  ...  17: g_log   19: g_object_ref   20-21: <unknown>
  22: gtk_icon_theme_lookup_icon   23: gtk_icon_theme_lookup_by_gicon   24-50: <unknown>
  51: parent_show<atomos_archive_manager::window::imp::Window>  (gtk4-0.11.5 subclass/widget.rs:488)
  58: gtk_widget_show   60: GtkWindowExt::present
  61: atomos_desktop_testkit::picture::presented_within   (picture.rs:202)
  63: window::window_with   (tests/window.rs:262)
  65: window::operations::operated   (tests/window/operations.rs:92)
  66: window::operations::saved_as   (tests/window/operations.rs:758)
thread 'main' panicked at crates/atomos-archive-manager/tests/window.rs:118:33:
the tests' process ended by signal: 11 (SIGSEGV) while the_archive_is_saved_as_another_type ran
```

The two unnamed frames between `g_object_ref` and
`gtk_icon_theme_lookup_icon` are GTK 4.18.6's static functions, which a
build with symbols names. M0.318's main thread names this path:
`icon_cache_lookup` (gtkicontheme.c:717) -> `real_choose_icon` (:2171)
-> `choose_icon` -> `gtk_icon_theme_lookup_icon` (:2504) ->
`gtk_icon_theme_lookup_by_gicon` (:4099).

From the test's own `present` to the critical, only GTK's code runs, and
our window class's `show`, which hands on to GTK's (`parent_show`).

The worker's half is not in a critical's stack: a GLib pool thread in
`load_icon_thread` drops the icon's last reference, and its finalize
waits for `icon_cache_lock`. Only a core taken at the critical holds
it, and no run of section 2 met the race.

## 2. The runs

**Machines:** atomos-build8 and atomos-build19 (Azure, 64 vCPU AMD EPYC
9V45, 251 GiB, the runs' files on the 3.5 TB NVMe scratch at /srv/work,
kernel 6.12.122+deb13-cloud-amd64, Debian 13, GTK 4.18.6+ds-2, GLib
2.84.4-3~deb13u5; `lscpu`, `free`, `uname` and `df` as read are kept as
[archivesegv-hosts.txt](0377-the-archive-manager-s-window-crash-is-gtk-s/archivesegv-hosts.txt)).

**Tree:** 46b25c9926 (develop, the same commit as
`refs/lanes/landmend-46b25c9926`) with this block's harness change.

**The program:** the one `cargo test --locked -p atomos-archive-manager
--test window --no-run --message-format=json-render-diagnostics` names.
It was built plainly, or as the coverage stage builds it: under `eval
"$(cargo llvm-cov show-env --export-prefix)"`, with a target directory of
its own.

**One run:** in a directory of its own, with `ulimit -c unlimited` (the
VMs' `core_pattern` is `core`):

```text
[G_DEBUG=fatal-criticals] TMPDIR=$(mktemp -d /var/tmp/as.XXXXXX) LLVM_PROFILE_FILE=<run>/%p.profraw \
RUST_BACKTRACE=1 timeout -k 30 1800 <window program> [--skip <test> ...] > <run>/log 2>&1
```

**Many at once:** `seq 1 <runs> | xargs -P <at once>`, the whole under
`nice -n 19` in the lane's unit:

```text
[taskset -c 0-7] bash -c "$(cat docs/measurements/0377-the-archive-manager-s-window-crash-is-gtk-s/archivesegv-hunt.sh)" hunt <plain|coverage> <runs> <at once> <G_DEBUG|-> [--skip ...]
```

A run that ended 0 without a core was removed; any other run kept its log
and its core.

**Skipped in runs c3 and c4:** six tests, each by `--skip`. A fatal
critical would stop at these first: the five with file choosers (section
3's criticals) and the one with the synthetic key (section 5's). The
target has 57 tests, one of them ignored, so 50 ran.

- `a_new_archive_is_named_checked_and_started`
- `an_archive_chosen_opens_in_a_free_window`
- `files_and_folders_are_added_to_the_archive`
- `the_archive_is_saved_as_another_type`
- `an_extraction_asks_to_make_the_folder_and_to_replace`
- `the_context_menu_opens_by_key_and_by_click`

| Run | Build | At once | Processors | `G_DEBUG` | Runs | Exit 0 | Signal 11 | Icon-cache critical | Wall a run (median) | The VM's load at a run's end (1 min, min-max) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| p | plain | 8 | 64 | -- | 300 | 300 | 0 | not read | 38 s | 7-131 |
| c | coverage | 8 | 64 | -- | 300 | 300 | 0 | not read | 37 s | 6-42 |
| c3 | coverage | 24 | 64 | `fatal-criticals` | 600 | 600 | 0 | 0 | 37 s | 30-184 |
| c4 | coverage | 24 | 8 (`taskset -c 0-7`) | `fatal-criticals` | 600 | 600 | 0 | 0 | 53 s | 22-94 |

Runs p and c did not stop at criticals, and their logs went with their
run directories. They count the signal, not the critical: a critical of
section 1 that a run survived is in neither count.

Two earlier forms of c3 preceded it:
- **Five tests skipped:** only the tests with file choosers left out. All
  300 runs stopped within 5 s at section 5's critical; their core is kept
  as `keyforward`.
- **A check:** 24 runs with all six skipped, 24 of 24 exit 0.

The gate's one capture came from a stage 2 whose coverage job runs every
crate's tests at once.

## 3. GTK's path bar (roadmap M0.419)

### The path bar gone

`an_extraction_asks_to_make_the_folder_and_to_replace`, run alone with
`G_DEBUG=fatal-criticals` (plain build, atomos-build19), stopped at its
first critical (signal 5, core dumped). The core, read with gdb and
Debian's debuginfod (the lane's records, `boxcritical/gdb.txt`; frames 7
to 12, GLib's dispatch and the testkit's wait, left out here; frames 16
and on, outside the transcript's 16, are `close_chooser` and
`extraction_questions`, as the run's own backtrace in `log` says):

```text
#4  0x00007f71349600b3 in gtk_path_bar_set_file_finish (info=0x7f710801a0c0, result=<optimized out>) at ../../../gtk/gtkpathbar.c:774
#5  0x00007f71359b6c73 in g_task_return_now (task=task@entry=0x55c85ec427d0 [GTask]) at ../../../gio/gtask.c:1363
#6  0x00007f71359b6cad in complete_in_idle_cb (task=0x55c85ec427d0) at ../../../gio/gtask.c:1377
#13 0x000055c84a548a89 in atomos_desktop_testkit::main_loop::settled () at crates/atomos-desktop-testkit/src/main_loop.rs:62
#14 0x000055c84a4be651 in atomos_desktop_testkit::main_loop::until_within::<window::close_chooser::{closure#1}> () at crates/atomos-desktop-testkit/src/main_loop.rs:93
$1 = {file = 0x55c85ec7f430, mount = 0x0, root_file = 0x55c85e6f6ef0, parent_file = 0x55c85ec55160, path_bar = 0x55c85e7086d0, new_buttons = 0x55c85ec80080 = {0x55c85ebc1040, 0x7f7104008950, 0x55c85e82f0b0, 0x55c85ebae0b0}, fake_root = 0x0, cancellable = 0x55c85ec81f00 [GCancellable], first_directory = 0}
$2 = {parent_instance = {parent_instance = {g_type_instance = {g_class = <error reading variable: Cannot access memory at address 0x0>}, ref_count = 0, qdata = 0x0}, priv = 0x55c85e708580}, buttons_box = 0x55c85e6f5e30, scrolled_window = 0x0, root_file = 0x0, home_file = 0x0, desktop_file = 0x0, cancellables = 0x0, get_info_cancellable = 0x0, ...}
   0x7f71349600a6 <gtk_path_bar_set_file_finish+38>:	mov    0x20(%rbp),%rax
   0x7f71349600aa <gtk_path_bar_set_file_finish+42>:	mov    0x20(%rax),%rdi
   0x7f71349600ae <gtk_path_bar_set_file_finish+46>:	call   0x7f7134722490 <gtk_box_remove>
```

- **`$1`** is `*info`. gdb's GLib list printer shows the four entries of
  `new_buttons`.
- **`$2`** is `*info->path_bar`. Its instance has no class and a
  reference count of 0: it was finalized, and its dispose had cleared
  `scrolled_window` and `get_info_cancellable`.
- **The two loads** before the call read `info->path_bar`, then its
  `buttons_box`, once for each new button.

### The path bar alive

The Document Scanner's
`a_name_given_its_extension_is_asked_about_where_taken`, run the same way
(`livingpathbar/gdb.txt`), stopped at the other critical,
`gtk_box_remove: assertion 'gtk_widget_get_parent (child) == (GtkWidget
*)box' failed`. It came from the same line and the same idle, under the
test's wait for a chooser's answer (`chooser_answered`):

```text
$1 = {..., path_bar = 0x561437120310 [GtkPathBar], new_buttons = 0x561437574b00 = {0x5614375727d0, 0x56143753b450, 0x7f61a8024f50, 0x7f61b80044a0, 0x7f61b00187c0}, ...}
$2 = {parent_instance = {parent_instance = {g_type_instance = {g_class = 0x5614372f7bc0 [g_type: GtkPathBar/GtkWidget/GInitiallyUnowned]}, ref_count = 2, ...}, buttons_box = 0x561437357900 [GtkBox], ...}
```

The path bar lives and its box is a box, but the five buttons were never
the box's children.

### The cause, in GTK's source

The source read is GTK's main branch (9fae511e77 of 2026-12-22, version
4.25.1-229); in 4.18.6 the same code stands three lines higher. In
gtkpathbar.c:

1. `_gtk_path_bar_set_file` stores the path bar in its `SetFileInfo`
   without a reference (:949). It cancels a query still under way for an
   earlier folder (:952-953), then asks for each folder by
   `g_file_query_info_async`.
2. `gtk_path_bar_dispose` cancels every query (:288-289).
3. GIO answers a cancelled query later, from an idle of the main loop.
4. `gtk_path_bar_get_info_callback` (:797) reads no result and calls
   `gtk_path_bar_set_file_finish (info, FALSE)` (:812). It does so
   before its own assertions that the path bar lives (:816-817).
5. That function's failure branch (:769-781) passes
   `info->path_bar->buttons_box` to `gtk_box_remove` for every button
   made so far. No such button is in the box: only the success branch
   puts them there (:763).

So the code has two defects:
- **The missing reference.** With the path bar gone, the answer reads
  freed memory. While no allocation has taken the block, GTK's type check
  refuses it and says the critical. Once one has, the read is of another
  object's field: a crash, or a remove from a box that is not the path
  bar's.
- **Buttons that never entered the box are removed.** GTK's check refuses
  the remove, and nothing crashes.

### Who meets it

Every chooser that `GtkFileDialog` shows in its own process meets it.
atomos serves no FileChooser portal until roadmap M22.98, so a person's
apps show such choosers too.

**The path bar gone** comes with a chooser closed before its path bar has
its answers. In the coordinator's capture folder, among the stage 2 logs
of 2026-12-24 and 2026-12-25:
- **The Archive Manager's window target** (counted within its part of
  each log, read 2026-12-25 09:35): 190 logs ran it, and one of them
  ended on a full disk. 185 of the other 189 hold the critical, 2 to 18
  times a log, from the new-archive, extraction and save-as tests. Four
  hold none.
- **The Document Scanner:** `without_a_documents_folder_the_save_dialog_picks_none`,
  `the_save_dialog_offers_the_name_and_the_folder`.
- **The Text Editor:** `save_as_writes_where_the_dialog_says_with_its_line_ends_and_encoding`,
  `the_text_editor_keeps_every_interaction_pattern`.

**The path bar alive** comes with a chooser whose folder changes before
the answers for the first are in. It stands in 113 of those logs, among
them these Document Scanner tests:
- `page_files_there_already_are_asked_about_first`
- `a_name_given_its_extension_is_asked_about_where_taken`
- `a_new_document_with_changes_asks_first`
- `open_folder_asks_for_a_folder_beginning_in_the_one_shown`

and the Clocks' `export_laps_writes_the_laps_where_the_file_chooser_says`.

The tests cancel a chooser as soon as it shows. A person cancels later,
by which time a local disk's answers are in; a slow mount (a network
share, a sleeping disk) keeps them out for as long as a person takes. No
signal 11 with this stack is captured.

No use of the API in our code avoids it: `GtkFileDialog` makes, shows and
destroys the chooser, and no handle to the chooser or its path bar is
ours.

### No wait for the answers before a test closes its chooser

The tests could leave the freed read out of the gates by waiting, as a
person does, until the chooser's path bar has its answers before they
close it. No event says so through GTK's interfaces (GTK main 9fae511e77,
read 2026-12-25):

- `GtkFileChooser`, `GtkFileChooserDialog` and `GtkFileDialog` declare no
  signal (`g_signal_new` appears in none of gtkfilechooser.c,
  gtkfilechooserdialog.c and gtkfiledialog.c);
- `GtkFileChooserWidget`'s signals are its key bindings' actions only
  (`location-popup` to `places-shortcut`, gtkfilechooserwidget.c:6379-6629),
  and its properties are `search-mode`, `subtitle` and `show-time`
  (:154-156), none of which changes when the answers come;
- the answers reach only `GtkPathBar`, a type of GTK's own: gtkpathbar.c
  is among GTK's private sources (gtk/meson.build:135), and no header of
  it is installed. Its one signal, `path-clicked`, is a person's click.

A wait would have to find the path bar by its type's name in the
chooser's widget tree and watch its private box fill: GTK's internals,
which a release may change without a word. The tests keep closing their
choosers as they do, and roadmap M0.419 names this stack, so that a
signal 11 of it is told from M0.318's.

## 4. The class across the windows

The coordinator's capture folder (with each gate's kept evidence and
foldj's loop logs) was read on 2026-12-25 for every
`object_already_finalized' failed, logged from`: the form with a stack,
written since the testkit's writer (cc5a013589, 2026-12-24).

| Window | Test | Runs | The stack |
| --- | --- | --- | --- |
| The shell | `quick_settings::the_menu_shows_what_its_owners_say` | 8 (the gates of fileservicegrants, powersocket, watchdograce and bootingpath; four of foldj's loops) | `g_object_ref` <- `gtk_icon_theme_lookup_icon` <- `gtk_icon_theme_lookup_by_gicon` |
| The Clocks | `every_list_s_rows_have_one_shape_with_their_controls_beside_them` | 1 (fasthalt's gate, its kept coverage failure) | `g_object_ref` <- `gtk_icon_theme_lookup_icon` <- GTK's unnamed frames <- `parent_realize<atomos_clocks::window::imp::Window>` <- `parent_show` |
| The Archive Manager | `the_archive_is_saved_as_another_type` | 1 (consolekept) | as the shell's |

All ten pass through M0.318's `icon_cache_lookup`, which every lookup by
name passes through, whatever the caller. No other stack appears.

The same critical without a stack, from before the writer, stands in two
more windows' tests, not classified here:
- Files: `the_keyboard_reaches_every_control_of_the_window`,
  `operations_cancelled_end_without_a_word`.
- The Clocks: `an_alarm_is_edited_cancelled_and_removed_through_its_dialog`,
  `a_stopwatch_s_row_starts_pauses_and_laps_it`.

The Archive Manager has no code of its own that looks up icons. The apps
that do call `gtk::IconTheme::lookup_icon` on GTK's thread, as GTK's own
widgets do: the Camera (`capture.rs:525`) and the Weather's hourly graph
(`hourly_graph/imp.rs:117`). The race is in GTK's lock and reference, not
in the caller.

Section 3's defect reaches every app with a `GtkFileDialog`: the Archive
Manager, the Clocks' stopwatch, the Document Scanner, the Sound Recorder
and the Text Editor.

## 5. The context-menu test's synthetic key (roadmap M0.420)

`the_context_menu_opens_by_key_and_by_click`
(`tests/window/navigation.rs:754`) presses keys by emitting `key-pressed`
on each key controller of the list in turn, until one handles it
(`key_pressed`, :690-706).

The list has two key controllers:
- **The list's own** (`keys`, `src/window/mod.rs:515`), added after the
  capture but first in the list the helper walks, since GTK puts a
  controller added later in front: it handles the menu key, Shift+F10 and
  Delete, so the test's presses of those stop there.
- **The path bar's search capture** (`set_key_capture_widget`,
  `src/window/mod.rs:467`): the test's `a` (:754) and plain `F10` (:755)
  pass the list's own and reach it.

In GTK 4.18.6, the capture's handler (`capture_widget_key_handled`,
gtksearchentry.c:910) forwards the key to the entry's text with
`gtk_event_controller_key_forward` (gtkeventcontrollerkey.c:348). That
needs the event under way, and an emitted press has none: the critical,
and `false`.

A person's key reaches the controller with its event, and typing in the
list starts a search. Nothing crashes. The test drives a controller of
GTK's that emission cannot drive. It needs a press that carries its event
(M0.420).

Leaving capture-phase controllers out of the test's helper was tried and
does not help: GTK 4.18's controller is not in the capture phase, and 8
of 8 runs with the helper changed so stopped at the same critical (the
change and the eight runs' logs: `archivesegv-keyfix-run/`).

## 6. Records

Beside this record, in
[0377-the-archive-manager-s-window-crash-is-gtk-s/](0377-the-archive-manager-s-window-crash-is-gtk-s/):
- the hunt's script, `archivesegv-hunt.sh`;
- the helper change of section 5: `archivesegv-keyfix-run/helper-change.txt`;
- the hosts' facts: `archivesegv-hosts.txt`;
- one line a run: `archivesegv-indexes/`.

Kept with the lane's records, outside the repository (the note after the
answer says why):
- the hunt's outputs: `archivesegv-before-*.out`, `archivesegv-pairhunt*.out`,
  `archivesegv-livingpathbar.out`, `archivesegv-keyfix.out` with the eight
  runs' logs of `archivesegv-keyfix-run/`;
- the cores with their programs and gdb's transcripts:
  `archivesegv-cores/` (`boxcritical`, `livingpathbar`, `keyforward`).

## 7. The hunt's script, verbatim

Run on the build VM, from the root of a checkout of the tree, as
`bash -c "$(cat docs/measurements/0377-the-archive-manager-s-window-crash-is-gtk-s/archivesegv-hunt.sh)" hunt <arguments>`
(run c4 with `taskset -c 0-7` before `bash`; section 3's Document Scanner
run with `ATOMOS_HUNT_PACKAGE=atomos-document-scanner`). It is a
measurement's tool, kept here so that the runs can be repeated; nothing
of it ships. It lies beside this record as
[archivesegv-hunt.sh](0377-the-archive-manager-s-window-crash-is-gtk-s/archivesegv-hunt.sh),
the lab's script as it ran, with the paths made the repository's.

```bash
# archivesegv's hunt (a measurement on a build VM, never shipped): run from
# the root of a checkout, on the build VM, by
#   bash -c "$(cat docs/measurements/0377-the-archive-manager-s-window-crash-is-gtk-s/archivesegv-hunt.sh)" hunt <plain|coverage> <runs> <at once> <G_DEBUG or -> [<window target arguments>...]
# Builds the Archive Manager's window target as the gate's coverage stage
# does (cargo llvm-cov show-env) or plainly, runs it <runs> times, <at once>
# at a time, each run in a directory of its own with cores kept, and writes
# one line a run to <out>/index: number, exit code, wall seconds.
set -u
mode=$1 runs=$2 par=$3 gdebug=$4
shift 4
extra="$*"
root=$PWD
stamp=$(date +%Y%m%dT%H%M%S)
out=$root/target/archivesegv-hunt/$mode-$gdebug-$stamp
mkdir -p "$out"
if [ "$mode" = coverage ]; then
  eval "$(cargo llvm-cov show-env --export-prefix)"
  export CARGO_TARGET_DIR=$root/target/archivesegv-coverage
else
  export CARGO_TARGET_DIR=$root/target/archivesegv-plain
fi
echo "hunt: $mode, $runs runs, $par at once, G_DEBUG=$gdebug, into $out, on $(hostname), $(nproc) cores, load $(cut -d' ' -f1-3 /proc/loadavg)"
pkg=${ATOMOS_HUNT_PACKAGE:-atomos-archive-manager}
echo "hunt: package $pkg"
exe=$(cargo test --locked -p "$pkg" --test window --no-run --message-format=json-render-diagnostics \
  | grep -o '"executable":"[^"]*window-[^"]*"' | tail -1 | cut -d'"' -f4)
[ -x "$exe" ] || { echo "hunt: no window executable built"; exit 3; }
cp "$exe" "$out/window"
echo "hunt: executable $exe ($(stat -c %s "$exe") bytes)"
export out gdebug extra
one() {
  i=$1 d=$out/r$1
  mkdir -p "$d"
  t=$(mktemp -d /var/tmp/as.XXXXXX)
  cd "$d" || return
  ulimit -c unlimited
  s=$(date +%s)
  if [ "$gdebug" = - ]; then
    TMPDIR=$t LLVM_PROFILE_FILE=$d/%p.profraw RUST_BACKTRACE=1 timeout -k 30 1800 "$out/window" $extra >"$d/log" 2>&1
  else
    G_DEBUG=$gdebug TMPDIR=$t LLVM_PROFILE_FILE=$d/%p.profraw RUST_BACKTRACE=1 timeout -k 30 1800 "$out/window" $extra >"$d/log" 2>&1
  fi
  rc=$?
  e=$(( $(date +%s) - s ))
  find "$d" -maxdepth 1 -name '*.profraw' -delete
  rm -rf "$t"
  cores=$(find "$d" -maxdepth 1 -name 'core*' | wc -l)
  echo "$i $rc $e cores=$cores load=$(cut -d' ' -f1 /proc/loadavg)" >>"$out/index"
  if [ "$rc" = 0 ] && [ "$cores" = 0 ]; then rm -rf "$d"; else find "$d" -maxdepth 1 -name 'core*' ! -name '*.zst' -exec zstd -q -T4 --rm {} \; ; fi
}
export -f one
seq 1 "$runs" | xargs -P "$par" -I{} bash -c 'one {}'
echo "hunt: done; exit codes (count code):"
cut -d' ' -f2 "$out/index" | sort | uniq -c
grep -v ' 0 [0-9]* cores=0' "$out/index" || true
for f in "$out"/r*/log; do
  [ -f "$f" ] || continue
  echo "== $f"; grep -n -E 'signal|FAILED|object_already_finalized|panicked' "$f" | head -8
done
echo "hunt: out $out"
```

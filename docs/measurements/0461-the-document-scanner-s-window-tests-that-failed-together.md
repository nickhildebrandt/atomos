# 0461 -- The Document Scanner's window tests that failed together: GTK's file chooser answered before its folder, and a destroyed window's inhibition

**Date:** 2026-12-27
**Question:** Why did the Document Scanner's
`a_name_given_its_extension_is_asked_about_where_taken` and
`the_session_s_end_is_held_off_while_unsaved` fail together, once in 306
runs in each of two trees under a gate's load (2026-12-24, foldo's lab,
atomos-build15), what do they share, and does the mend hold under the
same load?
**Answer:** **Two defects, the first the second's showing.** The first
test answered GTK's own file chooser before the chooser had taken its
folder. GTK 4.18 takes a chooser's folder late, from GIO's answer
dispatched on the main context, and reads the name to save under against
that folder; an Accept given before finds no folder, and GTK drops it
without a word: the chooser stays open, and the test's wait for it to
close ran out. The second test then found the session still held off by
the first test's window, which the harness had destroyed: the window's
save dialog, never answered, held the window -- the Document Scanner held
its window strongly across each of its waits -- and the window's
`Unsaved` inhibition goes only with the window's last reference. Nothing
else the two tests share -- the display, the bus, the scan service's
stand-in, a dialog's thread -- took part. The test kit now answers a
chooser as a person can, once it shows its place
(`atomos_desktop_testkit::chooser`), for the five apps whose window tests
answer one; the Document Scanner holds its window weakly across every
wait, as the Text Editor does, so that a window destroyed under its
dialog is freed and its inhibition goes with it. The lab under load found
three more races on the way (section 4): the stand-in's threads changed
what tests wait for without waking them, mended on develop meanwhile
(9ef98af42e9); GTK's chooser frees its path bar under a walk still
running, and the process ends by `SIGSEGV` as the walk's answer comes --
GTK's defect of roadmap M0.419, a person can meet it -- so the kit waits
for the path bar's walk; and GTK gives an inhibition back without
waiting, so a test reading the session's holds at once could still see
the test before's. Under one and the same load on one VM (atomos-build15,
12 processes a tree beside a 56-job build), the base failed 21 runs of
1,511 -- 4 of them a chooser left open and then the session's test, the
brief's pair or its siblings in the same file, 15 the stand-in's late
waits, 1 an inhibition still on its way, 1 GTK's icon-cache crash of
M0.318 -- and 1,477 of them said GTK's path bar's criticals; the tree
beside it, with the first form of the window's mend (section 6), failed
none of 1,511, and said none. Run again on the tree as
staged (the fourth lab, on develop 4d6b2d724d2e, atomos-build20, its load
heavier: median 198, max 441), the base failed 14 of 1,511 -- 5 a chooser
left open and then the session's test, 1 an inhibition on its way, 1
M0.318's crash, 7 in one minute in which the app's files were written
late in both trees -- and
the tree as staged failed 7: 6 in that same minute, as the base's, and 1
by GTK's path bar (M0.419), an answer it had cancelled come as a
success. No run of it left a chooser open or found the session held, and
none said the path bar's criticals.

## 1. The captures

Both failed runs
([`hc/w3-r62/log.zst`](0461-the-document-scanner-s-window-tests-that-failed-together/hc/w3-r62/log.zst)
and
[`hcbase/w1-r39/log.zst`](0461-the-document-scanner-s-window-tests-that-failed-together/hcbase/w1-r39/log.zst),
the lab's note of them
[README.txt](0461-the-document-scanner-s-window-tests-that-failed-together/README.txt))
end the same way: `a_name_given_...` panics at `tests/window.rs:570`,
"the file chooser closes did not happen in time", 30 s after the test
began; three tests later, `the_session_s_end_...` fails its first
assertion, `services.held() == []`, holding the Document Scanner's
`Unsaved` inhibition. The tests between pass, each with windows of its
own; the second failure is the first's window, not a timing of its own.
In `hc` the first of the test's two choosers stayed open (no
recently-used entry for `letter` was written, which GTK writes as it
accepts); in `hcbase` the first closed and the second, `memo`, stayed
open. Either chooser of the test can stay: the race is each answer's.

## 2. The chooser answered before its folder

Read in GTK 4.18.6, as Debian 13's `libgtk-4-1` 4.18.6+ds-2 on the build
VMs ships it (with libadwaita 1.7.6 and GLib 2.84.4):

- `GtkFileDialog` sets the chooser's first folder before showing it
  (`gtkfiledialog.c`, `create_file_chooser`), and
  `gtk_file_chooser_set_current_folder` only asks GIO for the folder
  (`gtkfilechooserwidget.c`,
  `gtk_file_chooser_widget_update_current_folder`): GIO answers on a
  worker thread, and the folder is taken -- for the list, and as the base
  folder of the name's entry -- in `update_current_folder_get_info_cb`,
  when the answer is dispatched on the main context.
- An accepting response asks `gtk_file_chooser_widget_should_respond`,
  which reads the entry's name against its base folder
  (`check_save_entry`). Without a base folder a relative name resolves to
  nothing (`gtkfilechooserentry.c`,
  `gtk_file_chooser_get_file_for_text`), the name is "not well formed",
  and the dialog stops the response (`gtkfilechooserdialog.c`,
  `response_cb`): no answer reaches `GtkFileDialog`, and nothing is said.
- The test's helper set the folder and the name and emitted Accept at
  once, after a wait that only looked for the chooser to be visible --
  which it is in the very turn of the main loop that shows it. Unloaded,
  GIO's answer for the first folder was dispatched before the test's turn
  came; under load now and then it was not.
- A hazard of the same order: a folder set while the one before is still
  asked cancels GIO's question, and GTK takes the cancelled answer for a
  folder it cannot show -- it asks for that folder's parent, which may
  then take the place of the folder set, and says "The folder contents
  could not be displayed" (`update_current_folder_get_info_cb`'s error
  branch). Any answer hides the chooser, and hiding cancels a question
  still asked (`cancel_all_operations`), with the same words over the
  hidden chooser.

**Widened to its edge.** The test kit's own test
`a_chooser_s_answer_is_taken_once_it_shows_its_folder` gives the Accept in
the very turn of the main loop that showed the chooser, where GIO's answer
cannot yet have been dispatched: the chooser stays open, and the dialog
hears nothing, every run -- the race's window made the whole run -- and
then answers through the kit, which waits for the place, and the dialog
answers the file named there. A chooser moved before it has taken its
folder is read in GTK's source above and not run: such a chooser walks
its path bar still as the test ends (section 4), and a test that left GTK
work running on purpose would be a flake of its own. Its sibling
`a_chooser_is_moved_once_it_shows_its_first_folder` moves the chooser
through the kit, once begun.

A person sees the folder before choosing in it and does not meet the
early Accept.

## 3. The destroyed window's inhibition

The Document Scanner holds its `Unsaved` inhibitor in its window's state
and lets it go when the document is saved or emptied, or with the
window's last reference (decision 0209: the drop is its one release).
GTK destroys a window without disposing it (`gtkwindow.c`,
`gtk_window_destroy`: hidden, taken off the toplevels and off its
application, unrealized), and GTK keeps the session's inhibition when a
window leaves its application (`gtkapplication-wayland.c`,
`gtk_application_impl_wayland_window_removed`, frees only an inhibitor
with no session cookie). The save dialog's future, made by `glib::clone!`
with a weak window, upgrades the window as it first runs and holds it
for the future's whole life, across the wait for the chooser's answer;
the harness destroys a failed test's windows, its chooser among them, and
nothing answered it again. The window, its pages and its inhibitor lived
on to the process's end. Seven more of the window's futures held it so
across their waits: the scanners' listing, a scanner's capabilities, a
scan's beginning and each of its pages, a page's picture decoded, a key
confirmed, the file written and the draft read back.

Neither GTK's chooser nor its `GtkFileDialog` holds the window it is
shown over: `GtkNativeDialog` and `GtkWindow` keep their transient parent
by a bare pointer, cleared as the parent is destroyed
(`gtknativedialog.c`, `gtk_native_dialog_set_transient_for`;
`gtkwindow.c`, `gtk_window_set_transient_for`), and the `save_future` of
gtk-rs lets its parent go once it has asked. The window's own future was
the last holder.

The probe, `a_window_destroyed_while_its_save_dialog_waits_is_freed` -- a
window with a scanned page, its save dialog shown, the window destroyed
and the test's own reference dropped, then the window's weak reference
and the session read -- and its sibling
`a_window_destroyed_while_a_scanner_is_asked_is_freed`, the window
destroyed while the scan service's stand-in holds back its scanner's
capabilities, on atomos-build20:

| The window | Probe | Runs | The window freed | The session |
|---|---|---|---|---|
| develop 4d6b2d724d2e's | the save dialog | 1 | no: the wait failed at its bound, 30 s | not reached |
| develop 4d6b2d724d2e's | the scanner asked | 1 | no: the wait failed at its bound, 30 s | -- |
| this block's | the save dialog | every run since | yes | let go |
| this block's | the scanner asked | every run since | yes | -- |

The first form of this probe, run on the base before the window held
itself weakly, read only the session, and found it still held 30 s
later.

What a person would see: a Document Scanner window gone while one of its
waits still held it -- its save dialog's future is the one the tests met
-- leaves the session's end asking about unsaved changes of a window that
no longer exists, and keeps its pages in memory, until the app ends. The
dialog is modal over the window, so a person meets it only where the
window is destroyed under the dialog. The Text Editor, the other app that
holds `Unsaved`, already held its window weakly across its questions
(`close_after_asking`); the Document Scanner now does the same.

## 4. Found under load on the way

The lab (section 6) ran the window tests 12 processes at a time per tree.
Its failed runs, read end to end, showed three more races besides the
brief's -- two in the base as well, one that the first after-trees made
far more frequent.

**The stand-in's late waits.** `an_answer_for_a_scanner_no_longer_chosen_is_passed_over`
(at "the office scanner is asked", `tests/window/startup.rs`) and
`a_scan_stopped_as_it_begins_takes_nothing` (at "the service sees the app
go", `tests/window/scans.rs`) failed in the base and in the first
after-tree alike, as "found only when the wait's bound woke it" -- 28 of
the base's 37 failures over the three labs. The scan service's stand-in answers the
app on threads of its own and changes, under one lock, what tests wait
for -- the calls kept, the answers counted, the app's goodbye. Nothing
dispatched on the test's main context told of such a change, and the test
kit's wait (`atomos_desktop_testkit::wait`, `main_loop` then) fails such
a wait as late, as it should. This block's first after-trees woke the
main context as a service thread let the stand-in's lock go; develop
mended the same meanwhile (9ef98af42e9: the stand-in's `changed`
announces each change, as the kit's wait asks of a thread that changes a
state), and this block now takes develop's. No after-tree with either had
one: none in 462 runs of the second lab and none in 1,511 of the third,
where their before-trees had 3 and 15.

**GTK's path bar freed under its walk** (roadmap M0.419, measurement
0377 section 3, which read its criticals and found no signal 11 of it;
here is that signal, and a second). The first lab's after-tree ended
by `SIGSEGV` 12 times in 1,511 runs and by `SIGABRT` once, the second's by
`SIGSEGV` 4 times in 462: 15 of the 16 in
`the_draft_brings_the_document_back`, the test after the new
`a_window_destroyed_while_its_save_dialog_waits_...`, and one in
`a_file_saved_over_keeps_its_permissions`. A loop on atomos-build13 kept
a core within 36 runs; read with gdb against
Debian's libraries, the main thread died in `gtk_box_remove`, called from
a static function of GTK's -- disassembled, it walks a list of buttons
and removes each from a box, beside `g_file_is_native`,
`g_themed_icon_new` and `gtk_image_set_from_gicon`: `gtkpathbar.c`'s
`gtk_path_bar_set_file_finish` -- called from GIO's task return,
dispatched by the test's wait in `the_draft_...`. In GTK 4.18.6, as in
GTK's `main` on 2026-12-27:

- `_gtk_path_bar_set_file` walks from a folder up to the root, one
  `g_file_query_info_async` a folder, and makes a button for each answer;
  the buttons go into the bar only once the walk reaches the root. The
  walk holds its bar by a bare pointer.
- The bar's `dispose` cancels the walk and frees its box. GIO still
  answers, cancelled, and `gtk_path_bar_get_info_callback` does not look
  whether it was cancelled: `gtk_path_bar_set_file_finish (info, FALSE)`
  removes the buttons made so far from the box -- freed. An answer
  already on its way as the walk was cancelled comes as the folder
  itself, and the callback goes on with the bar: the `SIGABRT` was GTK's
  own `gtkpathbar.c:159:drop_node_for_cancellable: assertion failed:
  (node != NULL)`, the walk's cancellable no longer among the bar's.
- A walk cut short by another folder, the bar alive, removes buttons
  never put into the box: GTK says `gtk_box_remove: assertion
  'gtk_widget_get_parent (child) == (GtkWidget *)box' failed` once for
  each. These are 0226 §5's criticals, which 0377 section 3 traced to the
  path bar: 1,477 of the third lab's 1,511 runs of the base said them,
  none of its after-tree.

The new test answered its chooser right after the folder was taken and
held the chooser to its end; dropped there, the chooser was freed with
its walk up `/srv/work/blocks/.../tmp/...` still running, and the walk's
answer came in the next test. The kit's chooser now counts a folder shown
once its path bar shows it too -- holds the folder's button pressed, the
button that drags the folder, which it does only at the walk's end; until
then the bar keeps the walk before's buttons, the folder's among them
where it is above the folder shown before, not pressed -- and moves,
selects and answers only then. Valgrind's memcheck saw nothing of it on
atomos-build14 (0 errors over the test and the two around it): it runs
the threads one at a time, and there the chooser was not freed before
its walk ended.

The base itself ended by `SIGSEGV` once in the third lab, in
`a_file_saved_over_keeps_its_permissions` as above, right after
`the_save_dialog_offers_the_name_and_the_folder` had answered its
choosers the moment they showed: GLib said `object_ref: assertion
'!object_already_finalized' failed` from `gtk_icon_theme_lookup_by_gicon`
as the next window was shown, a freed icon asked for again: the main
thread's half of GTK's icon-cache race, roadmap M0.318 (GNOME/gtk#8654),
which M0.233's amendment of 2026-12-25 names for every such critical with
its stack. It is not this block's, and the after-tree had no crash in
1,511 runs.

What a person would see: an app that shows GTK's own chooser -- every
app today, the FileChooser portal waiting in roadmap M22.98 -- ends by
`SIGSEGV` when its file dialog is answered or closed before the dialog's
path bar shows the folder, as the walk's answer comes; on a local disk
the walk takes milliseconds, on a sleeping USB disk or a network share
long enough to press Escape in. Moving to another folder quickly only
says the criticals.

**An inhibition given back still on its way.**
`the_session_s_end_is_held_off_while_unsaved` failed alone twice in the
first lab's after-tree (1,511 runs), once in the second's (462), and
once in the third lab's base (1,511), at the same first assertion as the
brief's -- the session still holding
an `Unsaved` inhibition of the test before, `closing_with_changes_asks_first`,
whose windows had given theirs back as they were emptied or saved. GTK
asks the session manager for an inhibition synchronously but gives it
back with a call it does not wait for (`gtkapplication-dbus.c`,
`gtk_application_impl_dbus_uninhibit`, `g_dbus_proxy_call` with no
callback): the test, reading the session's holds at once as it began,
could come before the session manager had the call. It waits for the
session to hold nothing now, woken by the session manager's fake as the
call comes (`atomos_desktop_testkit::session`), and a hold no test gives
back still fails it at its bound.

## 5. The mend

- `atomos_desktop_testkit::chooser::Chooser`: GTK's chooser, found
  (`only`, `over` a window), begun (its first place shown: a folder in
  the list and in the path bar, or Recent), moved (once begun, then until
  the folder moved to is shown so), named, selected (a file in a chooser
  to open) and answered (once it shows its place, then until it closes);
  each wait is woken by the dispatch of GIO's answer (§5d rule 44). The
  Document Scanner's, the Clocks', the Archive Manager's, the Text
  Editor's and the Sound Recorder's window tests answer through it; their
  copies of the chooser's lookup went. The Text Editor's Save As tests
  pressed Save the moment the chooser showed, and its Open Folder test
  read the first folder the same moment: both wait for the folder now,
  and the Open test asserts the folder it begins in, as its name says.
  The Document Scanner's test of a dialog given no folder asserts the
  working directory GTK begins in, where it asserted only that the
  Documents folder was not offered. The kit's tests
  `a_chooser_to_save_given_no_folder_begins_in_the_working_directory` and
  `a_chooser_to_open_given_no_folder_begins_in_recent_and_a_file_is_chosen_there`
  hold where GTK begins.
- The Document Scanner's window holds itself weakly across every wait,
  as the Text Editor's does: one helper, `after`, awaits the work and
  hands its outcome to the rest only where the window still is, for the
  eight futures of section 3; a scan's pages and the files asked about
  before they are replaced are taken one wait at a time, each through it.
  The inhibitor keeps its one release, the drop, and decision 0209 and
  R23.15 are as they were. Section 3's two probes hold the window freed
  and the session let go.
- The Document Scanner's `inhibited` waits for the session to hold
  nothing before it begins, woken by the session manager's fake.

No wait was lengthened, no answer retried, no test serialised.

## 6. Under load

The lab of measurement 0226, run for two trees side by side on one VM so
that both share one load: "before" is the block's base (`git archive` of
its HEAD), "after" the block's tree as staged (its index tree, `git
write-tree`, printed by the lab); each twelve worker processes looping
the instrumented `window` binary, beside the workspace built again and
again with 56 jobs. The first three labs ran on develop 9cf6fc5870 and
count here for their before-trees and for what section 4 found: the
first after-tree without section 4's mends and with every reason of an
inhibitor let go with its window, the second without the path bar's wait
and the session's, the third (index tree b949f6a548d6) with the desktop
kit's inhibitor letting an `Unsaved` inhibition go as its window left its
application, the first form of section 3's mend, which this block no
longer has. The fourth ran the tree as staged on develop 4d6b2d724d2e,
index tree 3615fe58733d, which differs from the tree as staged now in
this measurement and the roadmap's rows, and in one line of the window's
`save`: its two returns, the dialog cancelled and a file with no path of
its own, made one for the coverage stage, which no test reached the
second by; what the window does is the same. The block was laid onto
develop 2f720c3710dd since: develop's changes in between to the files
this block touches are of their form (the settings schema's name typed,
the journal's entries read as fields, the test kit's display target's
list in a function of its own), none to the Document Scanner's window.
Azure Standard_D64ads_v7 Spot
VMs (64 vCPUs of an AMD EPYC 9V45, 251 GiB), Debian 13, Linux
6.12.122+deb13-cloud-amd64, shared with other lanes' gates.

Failures by their first cause, as read from each failed run's log: "a
chooser left open" is the brief's pair, `a_name_given_...` or another
test of `tests/window/document.rs` that answers a chooser
(`the_save_dialog_offers_the_name_and_the_folder`,
`page_files_there_already_are_asked_about_first`), with
`the_session_s_end_...` after it; "late" the stand-in's; "on its way" the
session's test alone; "stalled" a file written or a draft kept later
than its wait's bound, 30 s, in one minute in which every such failure of
both trees came; "signal" a run the process of which ended by one;
"criticals" the runs that said `gtk_box_remove: assertion ... failed`,
counted from the third lab on.

| Lab | VM, CET | Tree | Runs | Failed | A chooser left open | Late | On its way | Stalled | Signal | Criticals | Load median, max |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 | atomos-build20, 12:27--13:42 | base | 1,511 | 11 | 1 | 10 | 0 | 0 | 0 | -- | 178, 509 |
| 1 | | first after-tree | 1,511 | 23 | 0 | 8 | 2 | 0 | 13 | -- | |
| 2 | atomos-build15, 12:45--13:12, stopped | base | 466 | 5 | 2 | 3 | 0 | 0 | 0 | -- | 173, 306 |
| 2 | | second after-tree | 462 | 5 | 0 | 0 | 1 | 0 | 4 | -- | |
| 3 | atomos-build15, 13:27--14:44 | base | 1,511 | 21 | 4 | 15 | 1 | 0 | 1 | 1,477 | 162, 340 |
| 3 | | third after-tree | 1,511 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | |
| 4 | atomos-build20, 18:07--19:21 | base | 1,511 | 14 | 5 | 0 | 1 | 7 | 1 | 1,466 | 198, 441 |
| 4 | | as staged | 1,511 | 7 | 0 | 0 | 0 | 6 | 1 | 0 | |

Over the four labs the base failed 51 of 4,999 runs, a chooser left
open 12 times (1 in 417), the brief's pair among them; the third and
the fourth after-tree, both with the kit's chooser, left none open in
3,022 runs and said none of the path bar's criticals. Load is the VM's
one-minute load average as each run ended, both trees' runs together.

In the fourth lab, other lanes' gates shared the VM, and the load
passed the third's: 373 to 412 in the minute from 18:36:50 to 18:37:10,
in which 7 runs of the base and 6 of the tree as staged failed alike,
every one waiting for a file the Document Scanner writes (a document
saved, a draft kept), each written through a replacement that is synced
to the disk before it is renamed. Both trees write so, and none of the
block's change does; this measurement did not read the VM's kernel log
(not open to a lane's user), so a stall of the disk under the VM's
writes is the reading the timing gives, not a proof. The other failure
of the tree as staged, `w3-r71`, is GTK's path bar again: `Gtk:ERROR:
gtkpathbar.c:159:drop_node_for_cancellable: assertion failed: (node !=
NULL)`, `SIGABRT`, in `a_name_given_its_extension_is_asked_about_where_taken`
after its first chooser's Accept, no `gtk_box_remove` critical before it
-- an answer GTK had cancelled came as a success, as in section 4, in a
chooser the kit answered only once its walk had ended. The walk is not
the path bar's only question: its home and desktop buttons ask for their
icons by the same list of cancellables (`set_button_image`), and a new
chooser walks to `/` before its first folder's walk cancels that; no
core was kept, so which question it was is not known.

The lab, verbatim but for its last comment line, whose path is made the
repository's, run on the build machine from the root of a checkout of the
tree by `bash -c "$body"` with `WORKERS=12 RUNS=1500 MINUTES=340` before
it:

```bash
# scannerload lab, two trees at once (measurement 0226's lab, extended):
# the Document Scanner's window tests, instrumented as the coverage stage
# builds them, looped by WORKERS processes per tree while the workspace is
# built again and again beside them (a gate's load); "before" is the base
# commit (HEAD of the VM's block), "after" the block's tree with its staged
# change. A failed run keeps its log and its pictures under target/lab/.
# Run from the root of a checkout: bash -c "$(cat lab.sh)".
set -u
root=$PWD
out=$root/target/lab3
rm -rf "$out"; mkdir -p "$out/before" "$out/after"
before=$root/target/lab3-before-tree
rm -rf "$before"; mkdir -p "$before"
git archive HEAD | tar -x -C "$before" || exit 1
echo "before: $(git rev-parse HEAD)  after: $(git rev-parse HEAD) + staged ($(git diff --cached --stat | tail -1)), index tree $(git write-tree)"
build() { # <tree> <target dir> <messages>
    ( cd "$1" && export CARGO_TARGET_DIR=$2 && eval "$(cargo llvm-cov show-env --sh)" &&
      export __CARGO_LLVM_COV_RUSTC_WRAPPER_RUSTFLAGS="$__CARGO_LLVM_COV_RUSTC_WRAPPER_RUSTFLAGS"$'\x1f'"-C"$'\x1f'"llvm-args=-runtime-counter-relocation" &&
      cargo test --locked -p atomos-document-scanner --test window --no-run --message-format=json-render-diagnostics >"$3" ) || return 1
    python3 -I -c 'import json,sys
for l in open(sys.argv[1]):
    m=json.loads(l)
    if m.get("reason")=="compiler-artifact" and m.get("executable") and m["target"]["name"]=="window": print(m["executable"])' "$3"
}
bin_before=$(build "$before" "$root/target/lab3-build-before" "$out/before/messages.json") || exit 1
bin_after=$(build "$root" "$root/target/lab3-build" "$out/after/messages.json") || exit 1
echo "binaries: $bin_before $bin_after"
[ -x "$bin_before" ] && [ -x "$bin_after" ] || exit 1
WORKERS=${WORKERS:-4} MINUTES=${MINUTES:-40} RUNS=${RUNS:-0}
end=$(( $(date +%s) + MINUTES*60 ))
echo "workers=$WORKERS per tree minutes=$MINUTES runs=$RUNS per tree nproc=$(nproc) load=$(cut -d' ' -f1-3 /proc/loadavg) start=$(date -u +%FT%TZ)"
more() { # <status file>
    [ "$(date +%s)" -lt "$end" ] && { [ "$RUNS" = 0 ] || [ "$(wc -l <"$1" 2>/dev/null || echo 0)" -lt "$RUNS" ]; }
}
# The load: the workspace built again and again, as a gate's other stages build it.
( while more "$out/after/status"; do rm -rf "$root/target/lab3-load"; CARGO_TARGET_DIR="$root/target/lab3-load" CARGO_BUILD_JOBS=56 nice -n 19 cargo build --workspace --tests -q >/dev/null 2>&1 || { echo "load build failed"; sleep 30; }; done; rm -rf "$root/target/lab3-load" ) &
load=$!
worker() { # <tree name> <tree> <binary> <worker>
    local name=$1 tree=$2 bin=$3 i=$4 n=0 rc run tmp
    while more "$out/$name/status"; do
        n=$((n+1)); run=$out/$name/w$i-r$n; mkdir -p "$run/prof"; tmp=$(mktemp -d /tmp/slab3.XXXXXX)
        ( cd "$tree/crates/atomos-document-scanner" && LLVM_PROFILE_FILE="$run/prof/%p-%m%c.profraw" ATOMOS_CI_RUN="$run" TMPDIR="$tmp" \
            timeout 900 "$bin" ) >"$run/log" 2>&1
        rc=$?
        rm -rf "$run/prof" "$tmp"
        echo "$i $n $rc $(grep -E '^test result' "$run/log" | head -1) load=$(cut -d' ' -f1 /proc/loadavg) boxremove=$(grep -c 'gtk_box_remove: assertion' "$run/log")" >>"$out/$name/status"
        if [ "$rc" = 0 ]; then rm -rf "$run"; else echo "FAILED $name w$i r$n rc=$rc: $(grep -E '^    [a-z_]+$' "$run/log" | tr -d ' ' | tr '\n' ' ')"; fi
        [ "$(awk '$3!=0' "$out/$name/status" | wc -l)" -le 40 ] || break
    done
}
workers=()
for i in $(seq 1 "$WORKERS"); do
    worker before "$before" "$bin_before" "$i" & workers+=($!)
    worker after "$root" "$bin_after" "$i" & workers+=($!)
done
wait "${workers[@]}"
wait "$load" 2>/dev/null
for name in before after; do
    echo "$name runs: $(wc -l <"$out/$name/status")  failed: $(awk '$3!=0' "$out/$name/status" | wc -l)"
    awk '$3!=0' "$out/$name/status"
done
echo "load median: $(grep -o 'load=[0-9.]*' "$out"/*/status | sed 's/.*load=//'  | sort -n | awk '{a[NR]=$1} END {print a[int((NR+1)/2)]}')  max: $(grep -o 'load=[0-9.]*' "$out"/*/status | sed 's/.*load=//'  | sort -n | tail -1)  end=$(date -u +%FT%TZ)"
for name in before after; do echo "$name runs with gtk_box_remove criticals: $(grep -c 'boxremove=[1-9]' "$out/$name/status")"; done
rm -rf "$before"
```

## 7. Left

- GTK's path bar (section 4, roadmap M0.419) is GTK's: a chooser freed
  under its walk ends the process, in every app that shows GTK's own
  chooser, until GTK looks whether a walk was cancelled before it touches
  its bar, or until the FileChooser portal of roadmap M22.98 shows the
  chooser in a process of its own. No report goes to GTK from atomos
  now: only the owner sends such (the coordinator, 2026-12-27). M22.98's
  row names the crash and its reproducer, the kit's own
  `a_window_destroyed_while_its_save_dialog_waits_...` as its first form
  was (section 4), and this measurement keeps the core. The kit waits for the walk alone: an answer GTK cancelled can still come as
  a success and end the process by GTK's assertion, once in the fourth
  lab's 1,511 runs of the tree as staged (section 6), its question not
  known without a core.
- GTK's chooser drops an early Accept and takes a cancelled folder for an
  unreadable one; both are GTK's, and a person, who sees the folder
  before choosing in it, does not meet the first.

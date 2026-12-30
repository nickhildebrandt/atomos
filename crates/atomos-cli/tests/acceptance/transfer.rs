// SPDX-License-Identifier: Apache-2.0

//! Text passed between two apps of a desktop machine (roadmap M22.5, the
//! compositor's porting record D-10): copied in one and pasted in the
//! other, selected in one and pasted in the other by the middle button,
//! and dragged from one into the other; and a copy pasted after the
//! program that made it was closed (D-20261224-1413-13) -- each by the
//! person's own key or click on the machine's screen, as the compositor
//! grants a selection and a drag. The receiving app is the Text Editor, which keeps the text
//! of a new document as a draft a few seconds after each change: the
//! draft is what the test reads back.

use std::path::Path;
use std::time::{Duration, Instant};

use atomos_journal::message::compositor::{
    COMPOSITOR_DRAG_ENDED, COMPOSITOR_DRAG_REFUSED, COMPOSITOR_DRAG_STARTED,
};
use atomos_testkit::qemu::{Machine, plain};
use atomos_testkit::screen::{Button, click, drag, hold_button, point};
use atomos_testkit::timeout::Timeout;

use super::booted::tail;
use super::compositor;
use super::desktop::{BAR_HEIGHT, PARKED, SCREEN, as_ada, first_screen_that, settled};
use super::desktop_apps::{activations, focused_by_the_person};
use super::pooled::as_root;

/// What the Calculator shows as [`super::desktop_overview::the_overview_and_the_switcher`]
/// leaves it: 6 x 7 worked out.
const ANSWER: &str = "42";

/// Where the Calculator, as that leaves it, shows the answer: the middle of
/// its two digits, the window centred in the work area beneath the top bar
/// (its text and caret span rows 323 to 347; the point 16 rows higher, set
/// before the bar took its room, lay above them).
const THE_ANSWER: (u32, u32) = (862, 336);

/// The Text Editor's application identifier: its name on the session bus,
/// which opens it.
const EDITOR: &str = "de.ts13.atomos.TextEditor";

/// The Text Editor's unit.
const TEXT_EDITOR: &str = "app-de.ts13.atomos.TextEditor.service";

/// The Text Editor's session and its store of drafts, kept aside before
/// the step starts it and put back once it is stopped, so that the steps
/// after -- Files opening a note in it, held to a reference picture -- find
/// the Text Editor as it was, without the draft pasted into here. The
/// copies' names are none `drafted` reads.
const KEEP_STATE: &str = "for d in ~/.local/share/de.ts13.atomos.TextEditor \
     ~/.local/state/atomos/text-editor; do rm -rf \"$d.kept\" && \
     { [ ! -e \"$d\" ] || cp -a \"$d\" \"$d.kept\"; } || exit 1; done";
const RESTORE_STATE: &str = "for d in ~/.local/share/de.ts13.atomos.TextEditor \
     ~/.local/state/atomos/text-editor; do rm -rf \"$d\" && \
     { [ ! -e \"$d.kept\" ] || mv \"$d.kept\" \"$d\"; } || exit 1; done";

/// The size the Text Editor's window opens at, its default
/// (`crates/atomos-text-editor/data/ui/window.ui`, upstream's), which
/// every point of the Text Editor's window below follows.
const EDITOR_SIZE: (u32, u32) = (700, 520);

/// An empty part of the Text Editor's header bar, from its window's top
/// left corner: past the Open and New Tab buttons, which the bar packs at
/// its start, and before the title, which it centres in a window of
/// [`EDITOR_SIZE`].
const HEADER_IN_WINDOW: (u32, u32) = (190, 23);

/// Points in the Text Editor's text, from its window's top left corner,
/// below its header bar: the middle button pastes at the first, the drag
/// drops at the second; both within a window of [`EDITOR_SIZE`].
const PASTED_IN_WINDOW: (u32, u32) = (331, 223);
const DROPPED_IN_WINDOW: (u32, u32) = (331, 173);

/// Where the Text Editor's window is moved, off the Calculator's answer
/// ([`THE_ANSWER`]), to the lower left: its left edge this far from the
/// screen's, its foot this far above the screen's, so that a window of
/// [`EDITOR_SIZE`] lies wholly on the screen.
const MOVED_MARGINS: (u32, u32) = (9, 30);

/// The top left corner of the Text Editor's window as it opens: a window
/// of [`EDITOR_SIZE`] centred in the work area beneath the top bar
/// ([`BAR_HEIGHT`]), where the compositor places a new window, and where
/// the steps before closed it, so where it comes back (decision 0361).
fn editor_opened() -> (u32, u32) {
    let bar = u32::try_from(BAR_HEIGHT)
        .unwrap_or_else(|_| panic!("a top bar of {BAR_HEIGHT} rows is no screen's"));
    (
        (SCREEN.0 - EDITOR_SIZE.0) / 2,
        bar + (SCREEN.1 - bar - EDITOR_SIZE.1) / 2,
    )
}

/// The top left corner of the Text Editor's window once moved
/// ([`MOVED_MARGINS`]).
const fn editor_moved() -> (u32, u32) {
    (MOVED_MARGINS.0, SCREEN.1 - MOVED_MARGINS.1 - EDITOR_SIZE.1)
}

/// The point `offset` from a window's top left corner `corner`.
const fn in_window(corner: (u32, u32), offset: (u32, u32)) -> (u32, u32) {
    (corner.0 + offset.0, corner.1 + offset.1)
}

/// Where the Text Editor's window is taken by its header bar, and let go.
fn header_moved() -> ((u32, u32), (u32, u32)) {
    (
        in_window(editor_opened(), HEADER_IN_WINDOW),
        in_window(editor_moved(), HEADER_IN_WINDOW),
    )
}

/// Where the middle button pastes, in the moved window's text.
const PASTED_AT: (u32, u32) = in_window(editor_moved(), PASTED_IN_WINDOW);

/// Where the drag drops, in the moved window's text.
const DROPPED_AT: (u32, u32) = in_window(editor_moved(), DROPPED_IN_WINDOW);

/// How far the pointer is first moved with the button held: past GTK's
/// threshold of 8 pixels, at which it starts a drag.
const NUDGE: u32 = 24;

/// The steps the pointer then takes to where the drag is dropped, each a
/// motion of its own.
const STEPS: u32 = 16;

/// The answer passes from the Calculator to the Text Editor three ways,
/// each read back from the Text Editor's draft: copied by Control+C, which
/// the Calculator has the keyboard for, and pasted by Control+V in the
/// Text Editor, opened after by its name on the session bus and given the
/// focus by the person ([`focused_by_the_person`]); selected by a double
/// click in the
/// Calculator and pasted by a click of the middle button in the Text
/// Editor's text; and dragged from the Calculator, where it is still
/// selected, and dropped in the Text Editor's text. The Text Editor is
/// stopped after.
pub(crate) fn text_passes_between_two_apps(
    machine: &Machine,
    port: u16,
    (key, root): (&Path, &Path),
) {
    machine
        .press_together(&["ctrl", "c"])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let before = settled(machine, "the Calculator's answer copied");
    as_ada(
        port,
        key,
        &format!("{KEEP_STATE} && {}", activations(&[EDITOR])),
        "the Text Editor could not be opened",
    );
    let deadline = Instant::now() + Timeout::Boot.duration();
    loop {
        if settled(machine, "the Text Editor") != before {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "the Text Editor drew no window\n{}",
            tail(&plain(&machine.said()))
        );
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): the screen read every second until the Text Editor drew its window; the event it should wait on instead: the compositor's line of its first frame, watched on the serial console as Machine::until_said waits"
        )]
        std::thread::sleep(Duration::from_secs(1));
    }
    // Shown without the focus, below the Calculator that has it: the
    // person gives it the focus, which raises it.
    focused_by_the_person(machine, port, key, EDITOR);
    let (header, moved_to) = header_moved();
    drag(&mut monitor(machine), header, moved_to, SCREEN)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let _ = settled(machine, "the Text Editor moved");
    // The clipboard: the Text Editor has the keyboard since it opened.
    machine
        .press_together(&["ctrl", "v"])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let held = drafted(machine, port, (key, root), 0, "the copied answer pasted");
    // The primary selection. The Calculator is made the active window by
    // a click of its own first, and the double click comes once both
    // windows are drawn anew: GTK counts a second press as a double click
    // only within 400 ms of the first by its own clock, and the
    // activation's redraw of both windows in software came between the
    // two presses of a double click on the inactive window and left
    // nothing selected (the block consolekept's first run: the Calculator
    // active, its answer unselected, the middle button's paste empty).
    click(&mut monitor(machine), THE_ANSWER, SCREEN, Button::Left, 1)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let active = settled(machine, "the Calculator active");
    click(&mut monitor(machine), THE_ANSWER, SCREEN, Button::Left, 2)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let selected = settled(machine, "the Calculator's answer selected");
    // Selected, the answer is drawn on the selection's colour; compared
    // whole, never printed, as a picture is millions of numbers.
    assert!(
        selected != active,
        "the double click selected nothing in the Calculator\n{}",
        tail(&plain(&machine.said()))
    );
    click(&mut monitor(machine), PASTED_AT, SCREEN, Button::Middle, 1)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let held = drafted(
        machine,
        port,
        (key, root),
        held,
        "the selected answer pasted by the middle button",
    );
    dragged(machine, port, root);
    let held = drafted(
        machine,
        port,
        (key, root),
        held,
        "the selected answer dragged and dropped",
    );
    a_copy_outlives_the_program_that_made_it(machine, port, (key, root), held);
    // The Text Editor closed where it was moved: the next step opens a file
    // in it, and it comes back there (decision 0361, `text-editor-opened`).
    as_ada(
        port,
        key,
        &format!("systemctl --user stop {TEXT_EDITOR} && {RESTORE_STATE}"),
        "the Text Editor could not be stopped",
    );
    let _ = settled(machine, "the Text Editor gone");
    // The last step on the arranged apps: each taken back by its header bar
    // to where a first start puts it, the Calculator above first, and the
    // pointer parked off the windows the steps after draw and compare --
    // every app comes back where it was closed (decision 0361), and the
    // steps after this one start them where a first start does.
    let mut qmp = monitor(machine);
    for (from, to) in [((916, 276), (540, 236)), ((200, 78), (320, 78))] {
        drag(&mut qmp, from, to, SCREEN)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }
    point(&mut qmp, PARKED, SCREEN)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    drop(qmp);
    let _ = settled(machine, "the two apps taken back");
}

/// The Text Editor's text, copied there by Control+C, is pasted into it
/// again by Control+V once the Text Editor was closed and started anew
/// (D-20261224-1413-13): the copy outlives the program that made it, as
/// the clipboard history's stand-in becomes the clipboard in the step the
/// closed program's copy goes. The text holds the answer `held` times, at
/// least three, and the Calculator's own copy, which the Calculator still
/// offers, once: a paste of `held` answers or more is the Text Editor's
/// copy, as one Control+V pastes at most twice. The Text Editor is left
/// open, its state kept aside again as at its first start.
fn a_copy_outlives_the_program_that_made_it(
    machine: &Machine,
    port: u16,
    (key, root): (&Path, &Path),
    held: usize,
) {
    // The Text Editor made the active window by a click in its text: the
    // Calculator is, since the click before its double click.
    click(&mut monitor(machine), PASTED_AT, SCREEN, Button::Left, 1)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let _ = settled(machine, "the Text Editor active");
    // The holder's lines as root reads them, in the system's journal: a
    // machine without a pool keeps its journal in memory alone, where
    // journald keeps no file of a person's own (journald.conf(5),
    // `SplitMode=`), so ada's own reading opens none.
    let before = copies_given_as_root(port, root);
    for keys in [["ctrl", "a"], ["ctrl", "c"]] {
        machine
            .press_together(&keys)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }
    // The clipboard history read the copy and gave its stand-in before the
    // Text Editor closes: its next such line waited for as the journal
    // follows it, within an answer's bound.
    let given = journal_count(&as_root(port, root, &given_after(before)));
    assert!(
        given > before,
        "the clipboard history read no copy of the Text Editor's text: {given} lines of copies \
         given, {before} before"
    );
    let _ = settled(machine, "the Text Editor's text copied");
    as_ada(
        port,
        key,
        &format!("systemctl --user stop {TEXT_EDITOR} && {RESTORE_STATE} && {KEEP_STATE}"),
        "the Text Editor could not be closed",
    );
    let closed = settled(machine, "the Text Editor closed");
    as_ada(
        port,
        key,
        &activations(&[EDITOR]),
        "the Text Editor could not be started anew",
    );
    // Its window drawn anew where it was closed (decision 0361), without
    // the focus, which the person gives it: the keyboard is hers to give.
    let _ = first_screen_that(machine, "the Text Editor started anew", |now| {
        *now != closed
    });
    let _ = settled(machine, "the Text Editor started anew");
    focused_by_the_person(machine, port, key, EDITOR);
    machine
        .press_together(&["ctrl", "v"])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    drafted(
        machine,
        port,
        (key, root),
        held.saturating_sub(1),
        "the copy of the closed Text Editor pasted",
    );
}

/// How many lines of copies read and given the clipboard history's journal holds
/// this boot: its line `a copy is read and its stand-in given: N bytes`
/// (`atomos_clipboard_history::holder`), which names no text.
const GIVEN_LINES: &str = "journalctl -b -q --no-pager -o cat -u atomos-clipboard-history.service \
     | grep -c '^a copy is read and its stand-in given' || true";

/// How many copies the clipboard history read and gave this boot, by the system's
/// journal as root reads it.
fn copies_given_as_root(port: u16, root: &Path) -> usize {
    journal_count(&as_root(port, root, GIVEN_LINES))
}

/// The script that follows the clipboard history's journal of this boot until
/// it holds one line of a copy given more than `before`, or an answer's bound
/// passes, and says how many it read: `grep` ends at that line, and
/// `journalctl` with it, as its output is closed.
fn given_after(before: usize) -> String {
    format!(
        "timeout {} journalctl -b -q --no-pager -o cat -f -n all -u atomos-clipboard-history.service \
         | grep -m {} -c '^a copy is read and its stand-in given' || true",
        Timeout::Answer.duration().as_secs(),
        before + 1
    )
}

/// The count [`GIVEN_LINES`] or [`given_after`] said.
fn journal_count(said: &str) -> usize {
    said.trim()
        .parse()
        .unwrap_or_else(|_| panic!("the clipboard history's journal counted {said:?}"))
}

/// The answer, still selected in the Calculator, dragged to the Text
/// Editor's text and dropped there, paced as a person drags: the button
/// held past the toolkit's threshold until the compositor says the drag
/// began ([`COMPOSITOR_DRAG_STARTED`], read again as its lines come on the
/// console) -- GTK asks for it once it has read the motion, which under
/// software rendering comes a second or more late, and a drag asked for
/// after the release is refused, as Mutter refuses it -- then moved over
/// the Text Editor, and let go only once the screen is still there, the
/// Text Editor having read where the drag is and taken it.
fn dragged(machine: &Machine, port: u16, root: &Path) {
    let earlier = drags_begun(port, root);
    // Pointed at the answer and let rest, then pressed there.
    point(&mut monitor(machine), THE_ANSWER, SCREEN)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    #[expect(
        clippy::disallowed_methods,
        reason = "human time: the pointer's pace: it rests before the press, as a person's hand does, so the drag begins where it points"
    )]
    std::thread::sleep(Duration::from_millis(40));
    hold_button(&mut monitor(machine), Button::Left, true)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let start = (THE_ANSWER.0 + NUDGE, THE_ANSWER.1);
    point(&mut monitor(machine), start, SCREEN)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let begun = compositor::awaited(
        machine,
        (port, root),
        &[&COMPOSITOR_DRAG_STARTED],
        Timeout::Start.duration(),
        |entries| entries.len() > earlier,
    );
    assert!(
        begun.len() > earlier,
        "the drag of the selected answer never began; what the compositor said of drags:\n{}",
        drags_said(port, root)
    );
    for step in 1..=STEPS {
        let between = |from: u32, to: u32| {
            let moved = (i64::from(to) - i64::from(from)) * i64::from(step) / i64::from(STEPS);
            u32::try_from(i64::from(from) + moved).unwrap_or(to)
        };
        let at = (
            between(start.0, DROPPED_AT.0),
            between(start.1, DROPPED_AT.1),
        );
        point(&mut monitor(machine), at, SCREEN)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        #[expect(
            clippy::disallowed_methods,
            reason = "human time: the pointer's pace: a person's hand moving across the screen, one step at a time"
        )]
        std::thread::sleep(Duration::from_millis(40));
    }
    let _ = settled(machine, "the drag over the Text Editor");
    hold_button(&mut monitor(machine), Button::Left, false)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
}

/// How many drags the compositor said began ([`COMPOSITOR_DRAG_STARTED`]),
/// as root reads its entries.
fn drags_begun(port: u16, root: &Path) -> usize {
    compositor::read_through(
        &|script| as_root(port, root, script),
        &[&COMPOSITOR_DRAG_STARTED],
    )
    .len()
}

/// Every entry of the compositor's that tells of a drag, as root reads
/// them: each begun, refused, dropped or cancelled.
fn drags_said(port: u16, root: &Path) -> String {
    let said = compositor::read_through(
        &|script| as_root(port, root, script),
        &[
            &COMPOSITOR_DRAG_STARTED,
            &COMPOSITOR_DRAG_REFUSED,
            &COMPOSITOR_DRAG_ENDED,
        ],
    );
    compositor::Listing(&said).to_string()
}

/// QMP, asked anew for each use: it takes one client at a time.
pub(crate) fn monitor(machine: &Machine) -> atomos_qemu::monitor::Qmp {
    machine
        .monitor()
        .unwrap_or_else(|error| panic!("QMP: {}", atomos_error::said(&error)))
}

/// How long the Text Editor's draft stays alike before it is taken as
/// saved: three times the delay of 2 s the Text Editor saves a draft after
/// its first change by, so that a paste that landed late is in it.
const SAVED: Duration = Duration::from_secs(6);

/// Waits until the Text Editor's newest draft holds the answer more often
/// than the `before` times it held it and has stayed alike for [`SAVED`],
/// and returns how often it holds it then. Each way of passing the answer
/// is so proven by a paste of its own, however often a paste before it
/// landed: the Text Editor repeats a key it reads late on its own, past its
/// delay of 500 ms, so that one Control+V may paste twice.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn drafted(
    machine: &Machine,
    port: u16,
    (key, root): (&Path, &Path),
    before: usize,
    what: &str,
) -> usize {
    let deadline = Instant::now() + Timeout::Start.duration();
    let mut last = (String::new(), Instant::now());
    loop {
        let draft = draft(port, key);
        let held = draft.matches(ANSWER).count();
        if draft != last.0 {
            last = (draft.clone(), Instant::now());
        }
        if held > before && last.1.elapsed() >= SAVED {
            println!("{what}: the draft holds {draft:?}");
            return held;
        }
        assert!(
            Instant::now() < deadline,
            "{what}: the Text Editor's draft holds {draft:?}, the answer {held} time(s), not \
             more than {before}; what the compositor said of drags:\n{}\n{}",
            drags_said(port, root),
            tail(&plain(&machine.said()))
        );
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): the draft asked over ssh every second; the event it should wait on instead: the Text Editor's line of the drop, watched on the serial console as Machine::until_said waits"
        )]
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// The Text Editor's newest draft, empty while it has saved none: the
/// newest part of its store of unsaved work, a version's text (a part is
/// named by its number, the index beside it by its word).
fn draft(port: u16, key: &Path) -> String {
    as_ada(
        port,
        key,
        "newest=$(find \"$HOME/.local/state/atomos/text-editor/drafts\" -mindepth 2 \
         -type f -regex '.*/[0-9]+' -printf '%T@ %p\\n' 2>/dev/null | sort -n | tail -n 1 \
         | cut -d' ' -f2-); [ -z \"$newest\" ] || cat \"$newest\"",
        "the Text Editor's drafts could not be read",
    )
}

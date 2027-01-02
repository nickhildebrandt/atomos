// SPDX-License-Identifier: Apache-2.0

//! The first overview of a session (roadmap M22.738, M22.743, M22.744): it
//! opens whole at the first press of Super, its component's first picture
//! drawn unseen and held ready; it breaks where the component is not held
//! ready; a folder typed after Super opens at Return; and the overview held
//! ready costs nothing at rest. The machine and the journal's readers are
//! [`super`]'s.

use std::cell::RefCell;
use std::path::Path;

use atomos_journal::message::compositor::{COMPOSITOR_OVERVIEW_LATE, COMPOSITOR_SHELL_PART_SERVED};
use atomos_testkit::qemu::Machine;
use atomos_testkit::screen::Region;
use atomos_testkit::timeout::Timeout;

use super::super::compositor::IDENTIFIER;
use super::super::entries;
use super::super::pooled::as_root;
use super::{
    OVERVIEW_SERVED, READ, entry_in_the_journal, found_in_the_followed_journal, let_go_and_started,
    machine_now, property, released_and_started, stopped_and_held, unit,
};

/// The journals the compositor's lines of the overview are read in: the
/// diagnostic record, where its debug lines go on a machine whose image
/// raises the desktop's detail -- as the desktop machine's of these claims
/// does (`super::super::desktop::a_desktop_machine_raised`) -- and the
/// journal, where its warnings go, interleaved (journalctl(1),
/// `--namespace=+`; decision 0352).
const RECORD_AND_JOURNAL: &str = "--namespace=+atomos-record";

/// What the compositor says at debug as the overview's component draws its
/// first picture unseen, held ready: a line of no catalogue's message,
/// found by its text (`atomos_compositor::desktop::OVERVIEW_HELD_READY`,
/// written again here: this crate depends on none of the desktop's).
const HELD_READY: &str = "the overview's component is held ready: its first picture drawn unseen";

/// What it says at debug of each opening
/// (`atomos_compositor::desktop::OVERVIEW_OPENED`), how it found its
/// component in its field [`COMPONENT`].
const OPENED: &str = "the overview opened";

/// The field of an opening that says how it found its component
/// (`atomos_compositor::desktop::OVERVIEW_COMPONENT`).
const COMPONENT: &str = "ATOMOS_OVERVIEW_COMPONENT";

/// The field of an awaited opening that says how long it awaited its
/// component's first picture, in microseconds
/// (`atomos_compositor::desktop::OVERVIEW_AWAITED`).
const AWAITED_USEC: &str = "ATOMOS_OVERVIEW_AWAITED_USEC";

/// [`COMPONENT`] of an opening whose component's picture was there.
const OPENED_READY: &str = "ready";

/// [`COMPONENT`] of an opening with no component to come with it.
const OPENED_UNCONNECTED: &str = "unconnected";

/// [`COMPONENT`] of an opening that awaited its component's first picture,
/// how long beside it.
const OPENED_AWAITED: &str = "awaited";

/// What an opening said without its component, the warning
/// `compositor-overview-late`.
const OPENED_LATE: &str = "late";

/// What the compositor says at debug of each client whose connection ended
/// (`atomos_compositor`'s `session::switches`), its process in its field
/// [`CLIENT_PID`].
const CLIENT_ENDED: &str = "a client ended its connection";

/// The field of a client's end that names its process.
const CLIENT_PID: &str = "ATOMOS_CLIENT_PID";

/// The colour of the dock's background (`.dash-background`, the shell's
/// `style.css`: `$system_overlay_bg_color`, #38383b), which the overview's
/// component draws opaque, at full opacity in every frame the overview
/// shows (`Desktop::placed_windows`).
pub(crate) const DASH: [u8; 3] = [0x38, 0x38, 0x3b];

/// The band of the desktop machine's 1280 x 800 screen the dock stands in:
/// its bottom hundred rows.
const DOCK_BAND: Region = Region {
    left: 0,
    top: 700,
    right: 1279,
    bottom: 799,
};

/// How an opening of the overview went: what the compositor said of its
/// component -- ready, awaited, with none, or late -- and whether the first
/// screen that showed the overview showed the component's dock.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Opening {
    /// The compositor's word of it: its [`COMPONENT`] -- an awaited one's
    /// microseconds beside it -- or [`OPENED_LATE`].
    said: String,
    /// The share of the dock's colour in the dock's band of the first
    /// screen of the overview.
    dock: f64,
}

impl Opening {
    /// Whether it opened whole: its component's picture ready as it was
    /// asked for, and its dock on the first screen of the overview.
    fn is_whole(&self) -> bool {
        self.said == OPENED_READY && self.dock > 0.05
    }
}

/// The opening of the overview Super gives, read -- what the compositor
/// says of it since the press, and the first screen that shows the
/// overview -- and the overview left by Escape: the claim of the first
/// overview's oracle, which its breaker reads too. The screen is read
/// every [`super::super::desktop::first_screen_that`] look, too seldom to see
/// each frame of the passage: the compositor's word, said as the passage
/// starts, holds for every frame of it -- the component, drawn at full
/// opacity in each frame the overview shows, there from its first or not
/// at all --, and the screen proves the component's picture was its
/// dock.
fn an_opening(machine: &Machine, (port, root): (u16, &Path), what: &str) -> Opening {
    an_opening_then(machine, (port, root), what, || {})
}

/// [`an_opening`], `then` done right after Super is pressed.
fn an_opening_then(
    machine: &Machine,
    (port, root): (u16, &Path),
    what: &str,
    then: impl FnOnce(),
) -> Opening {
    let pressed = machine_now(port, root);
    machine
        .press(&["meta_l"])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    then();
    let screen = super::super::desktop::first_screen_that(machine, what, |picture| {
        picture.share_of(atomos_palette::BACKDROP, 2) > 0.15
    });
    let said = opening_said(port, root, (pressed, what));
    machine
        .press(&["esc"])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    Opening {
        said,
        dock: screen.part(DOCK_BAND).share_of(DASH, 2),
    }
}

/// What the compositor said of the first opening of the overview since
/// `pressed`, on the machine's clock -- opened, read by its [`COMPONENT`]
/// field ([`OPENED`], at debug in the diagnostic record), or late, a
/// warning of the catalogue in the journal -- waited for within an
/// answer's bound; the test failed as `what` where it said none.
pub(crate) fn opening_said(port: u16, root: &Path, (pressed, what): (f64, &str)) -> String {
    let selected = format!("SYSLOG_IDENTIFIER={IDENTIFIER}");
    let said = RefCell::new(String::new());
    found_in_the_followed_journal(
        port,
        root,
        (
            &entries::command(
                &format!("{RECORD_AND_JOURNAL} -b --since=@{pressed:.6} --follow {selected}"),
                &[COMPONENT, AWAITED_USEC],
            ),
            Timeout::Answer.duration(),
        ),
        |line| {
            let entry = entries::Said::of_line(line)?;
            let at = entry.at()?;
            if at < pressed {
                return None;
            }
            let word = if entry.is(&COMPOSITOR_OVERVIEW_LATE) {
                OPENED_LATE.to_owned()
            } else if entry.text() == OPENED {
                let found = entry.field(COMPONENT)?;
                match entry.field(AWAITED_USEC) {
                    Some(awaited) => format!("{found} {awaited} us"),
                    None => found.to_owned(),
                }
            } else {
                return None;
            };
            said.replace(word);
            Some(at)
        },
    )
    .unwrap_or_else(|why| panic!("{what}: no opening said since {pressed}:\n{why}"));
    said.into_inner()
}

/// The overview left: the first screen without it. An opening's Escape is
/// its component's where that one connected meanwhile, and is answered once
/// it has started: a component stopped before would take it along, and
/// leave the overview open.
fn overview_left(machine: &Machine, what: &str) {
    let _ = super::super::desktop::first_screen_that(machine, what, |picture| {
        picture.share_of(atomos_palette::BACKDROP, 2) < 0.01
    });
}

/// The overview's component stopped, its start held ([`stopped_and_held`]),
/// and its connection's end said by the compositor ([`CLIENT_ENDED`]), which
/// sees it only a while after the unit stopped: until then an opening still
/// finds the component stopped.
fn component_stopped_and_gone(port: u16, root: &Path) {
    let process = property(port, root, &unit("overview"), "MainPID");
    let since = machine_now(port, root);
    stopped_and_held(port, root, "overview");
    let selected = format!("SYSLOG_IDENTIFIER={IDENTIFIER}");
    found_in_the_followed_journal(
        port,
        root,
        (
            &entries::command(
                &format!("{RECORD_AND_JOURNAL} -b --since=@{since:.6} --follow {selected}"),
                &[CLIENT_PID],
            ),
            Timeout::Answer.duration(),
        ),
        |line| {
            let entry = entries::Said::of_line(line)?;
            let at = entry.at()?;
            (at >= since
                && entry.text() == CLIENT_ENDED
                && entry.field(CLIENT_PID) == Some(process.as_str()))
            .then_some(at)
        },
    )
    .unwrap_or_else(|why| {
        panic!("the end of the overview's component, process {process}, was not said:\n{why}")
    });
}

/// The time of the first line the compositor said at debug since `since`,
/// on the machine's clock, that its overview's component is held ready
/// ([`HELD_READY`], in the diagnostic record), waited for until `within`.
fn held_ready_since(port: u16, root: &Path, since: f64, within: std::time::Duration) -> f64 {
    let selected = format!("SYSLOG_IDENTIFIER={IDENTIFIER}");
    found_in_the_followed_journal(
        port,
        root,
        (
            &entries::command(
                &format!("{RECORD_AND_JOURNAL} -b --since=@{since:.6} --follow {selected}"),
                &[],
            ),
            within,
        ),
        |line| {
            let entry = entries::Said::of_line(line)?;
            let at = entry.at()?;
            (at >= since && entry.text() == HELD_READY).then_some(at)
        },
    )
    .unwrap_or_else(|why| {
        panic!("{HELD_READY:?} was not said within {within:?} from {since}:\n{why}")
    })
}

/// The first overview of a session, started at `since` on the machine's
/// clock and named `start` in the lines (the owner, 2026-12-29 11:10: the
/// first press of Super after a start showed the search and the dock two
/// to three seconds after the overview): the overview's component, served
/// as the session starts, draws its first picture unseen before any press
/// -- held ready, which the compositor says --, and the first press opens
/// the overview with it, which the compositor says as ready: no frame of
/// the opening shows the overview without its search and dock. The time
/// from the component's connection to its picture held ready -- what its
/// start cost, which the first press paid before -- is read.
pub(crate) fn the_first_overview_of_a_session_opens_whole(
    machine: &Machine,
    port: u16,
    root: &Path,
    (start, since): (&str, f64),
) {
    let served = entry_in_the_journal(
        port,
        root,
        since,
        (&[&COMPOSITOR_SHELL_PART_SERVED], OVERVIEW_SERVED),
        Timeout::Boot.duration(),
    );
    let ready = held_ready_since(port, root, served, Timeout::Boot.duration());
    let pressed = machine_now(port, root);
    println!(
        "{READ} {start}: the overview's component held ready {:.3} s after it was served, \
         Super pressed {:.3} s after",
        ready - served,
        pressed - ready
    );
    let opening = an_opening(
        machine,
        (port, root),
        &format!("the first overview of {start}"),
    );
    println!("{READ} {start}: the first overview {opening:?}");
    assert!(
        opening.is_whole(),
        "{start}: the first overview: {opening:?}"
    );
}

/// The claim of the first overview broken by the preparation left out --
/// its oracle, [`an_opening`], reads the opening not whole -- three times:
/// the overview's component stopped, Super pressed, and its start let go
/// of right after the press ([`let_go_and_started`]) -- its first picture,
/// which takes its toolkit's start, comes within the opening's wait and
/// never before the press, however quick the component is (pressed as
/// its unit said it started, a component quicker than the press drew
/// first: open-reds row 282) -- opens the overview with its picture
/// awaited, never ready; the component stopped, its start held
/// ([`stopped_and_held`]) --
/// else the compositor's unit, which upholds it, would start it again
/// before the press --, Super opens the overview once the wait for its
/// component is over, said late, and no dock on the screen; and pressed
/// again, it opens at once with none to come, said so: a component gone
/// for good costs one wait, and until one connects again no press awaits
/// it -- why the start is pressed for before the wait in vain. Started
/// once more and held ready, the first press opens it whole again
/// ([`the_first_overview_of_a_session_opens_whole`]).
pub(crate) fn the_first_overview_breaks_without_its_component_held_ready(
    machine: &Machine,
    port: u16,
    root: &Path,
) {
    component_stopped_and_gone(port, root);
    let early = an_opening_then(
        machine,
        (port, root),
        "the overview as its component starts",
        || let_go_and_started(port, root, "overview"),
    );
    println!("{READ} the overview's component pressed for as it starts: {early:?}");
    assert!(early.said.starts_with(OPENED_AWAITED), "{early:?}");
    assert!(!early.is_whole(), "{early:?}");
    // A first picture an opening awaited and showed is never drawn unseen,
    // nor said held ready: the component started once more, undisturbed,
    // the overview left. Its process before is gone first, as an opening
    // that awaits one in vain says: the compositor may say that one's
    // picture held ready as late as it sees its end, and its word, which
    // names no process, would be taken for the new one's.
    overview_left(
        machine,
        "the overview opened as its component started, left",
    );
    component_stopped_and_gone(port, root);
    // Without its component the compositor answers Escape itself.
    let stopped = an_opening(machine, (port, root), "the overview without its component");
    println!("{READ} the overview's component stopped: {stopped:?}");
    assert_eq!(stopped.said, OPENED_LATE, "{stopped:?}");
    assert!(!stopped.is_whole(), "{stopped:?}");
    overview_left(machine, "the overview opened without its component, left");
    let again = an_opening(
        machine,
        (port, root),
        "the overview without its component, once awaited in vain",
    );
    println!("{READ} the overview's component stopped, pressed for again: {again:?}");
    assert_eq!(again.said, OPENED_UNCONNECTED, "{again:?}");
    assert!(!again.is_whole(), "{again:?}");
    overview_left(
        machine,
        "the overview opened at once without its component, left",
    );
    let started = machine_now(port, root);
    released_and_started(port, root, "overview");
    the_first_overview_of_a_session_opens_whole(
        machine,
        port,
        root,
        ("the overview's component started again", started),
    );
}

/// The folder [`a_folder_typed_after_super_opens_at_return`] has the
/// person's search open: the hardware harness's files-resize's, in ada's
/// home.
const SEARCHED_FOLDER: &str = "filesgrid";

/// How many empty files it holds, as files-resize's does.
const SEARCHED_FOLDER_FILES: u32 = 2_000;

/// How many times [`a_folder_typed_after_super_opens_at_return`] types it
/// (the coordinator's ruling of 2026-12-29: ten rounds, the overview closed
/// between them).
const SEARCH_ROUNDS: usize = 10;

/// Files' unit in ada's session, as its activation names it.
const FILES_UNIT: &str = "app-de.ts13.atomos.Files.service";

/// What ada's script says of a process of Files' unit that watches the
/// [`SEARCHED_FOLDER`], one line each: `watched by <pid>` -- the inotify
/// watch on the folder's inode that its window holds on the folder it shows
/// (`atomos-files`'s `Browser::watched`), which the kernel lists in the
/// process's `fdinfo`, the inode in hex. Nothing where the unit runs no
/// process, or none of them shows the folder.
fn folder_watched_by_files() -> String {
    format!(
        "inode=$(printf 'ino:%x ' \"$(stat -c %i ~/{SEARCHED_FOLDER})\") && \
         group=$(systemctl --user show -p ControlGroup --value {FILES_UNIT}) && \
         if [ -n \"$group\" ]; then \
           for process in $(cat \"/sys/fs/cgroup$group/cgroup.procs\"); do \
             if grep -qsF \"$inode\" /proc/$process/fdinfo/*; then echo \"watched by $process\"; fi; \
           done; \
         fi"
    )
}

/// The overview's component started anew, as its unit's restart does, and
/// served again by the compositor: Super pressed now opens the overview
/// before the new component's first picture, some hundreds of milliseconds
/// after its connection on the machine, or with it, should the picture
/// have come first. When it was served the second time, on the machine's
/// clock.
pub(crate) fn overview_started_anew(port: u16, root: &Path) -> f64 {
    let since = machine_now(port, root);
    as_root(
        port,
        root,
        &format!("systemctl restart {}", unit("overview")),
    );
    // Served twice: a part connects for its private protocol and for GTK;
    // the second is the one its surface comes on.
    let served = entry_in_the_journal(
        port,
        root,
        since,
        (&[&COMPOSITOR_SHELL_PART_SERVED], OVERVIEW_SERVED),
        Timeout::Answer.duration(),
    );
    entry_in_the_journal(
        port,
        root,
        served + 0.000_001,
        (&[&COMPOSITOR_SHELL_PART_SERVED], OVERVIEW_SERVED),
        Timeout::Answer.duration(),
    )
}

/// The overview's component started anew ([`overview_started_anew`]) and
/// held ready, as the compositor says: Super pressed now opens its first
/// overview, its picture drawn unseen.
pub(crate) fn overview_held_ready_anew(port: u16, root: &Path) {
    let served = overview_started_anew(port, root);
    held_ready_since(port, root, served, Timeout::Answer.duration());
}

/// Verifies: R21.7. Technique: scenario. Oracle: observation -- the
/// kernel's list of the folders Files' processes watch, and the screen.
///
/// The way into a folder the hardware harness's files-resize takes, ten
/// times (the owner, 2026-12-29: a delay or a lost key "darf auf gar keinen
/// Fall sein"): Super, the folder's name and Return, pressed one after
/// another as fast as QEMU sends keys -- the letters before the overview's
/// first frame, Return before the search service's answer -- and what
/// opened is the folder: Files shows it ([`folder_watched_by_files`]), and
/// the overview has closed. Every second round, the overview's component is
/// started anew first ([`overview_started_anew`]), so that the letters come
/// while its first picture is awaited and are held for it. Before each
/// round every app is stopped and the screen is the background alone -- the
/// overview closed between the rounds ([`super::super::desktop::every_app_stopped`]).
/// The folder is made once, of [`SEARCHED_FOLDER_FILES`] files, and the
/// search service asked to catch up with it, as it has long before a
/// person types its name.
pub(crate) fn a_folder_typed_after_super_opens_at_return(
    machine: &Machine,
    port: u16,
    (key, root): (&Path, &Path),
) {
    super::super::desktop::as_ada(
        port,
        key,
        &format!(
            "mkdir ~/{SEARCHED_FOLDER} && for file in $(seq 1 {SEARCHED_FOLDER_FILES}); do \
             : > ~/{SEARCHED_FOLDER}/f$file; done && busctl --user --timeout={}s {}",
            Timeout::Answer.duration().as_secs(),
            super::super::search::CAUGHT_UP
        ),
        "the folder was not made and taken in by the search",
    );
    // QEMU names a letter's key by the letter.
    let letters: Vec<String> = SEARCHED_FOLDER.chars().map(String::from).collect();
    let typed: Vec<&str> = std::iter::once("meta_l")
        .chain(letters.iter().map(String::as_str))
        .chain(std::iter::once("ret"))
        .collect();
    for round in 1..=SEARCH_ROUNDS {
        let _ = super::super::desktop::every_app_stopped(machine, port, key);
        let anew = round % 2 == 0;
        if anew {
            let _ = overview_started_anew(port, root);
        }
        let what = format!("round {round} of {SEARCH_ROUNDS}");
        let pressed = machine_now(port, root);
        machine
            .press(&typed)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let watched = super::super::desktop::as_ada_until(
            port,
            key,
            &folder_watched_by_files(),
            &format!("{what}: Files does not show ~/{SEARCHED_FOLDER}"),
            |said| said.contains("watched by "),
        );
        super::super::desktop::first_screen_that(
            machine,
            &format!(
                "{what}: {}",
                super::super::desktop_overview::desktop_shown_criterion()
            ),
            super::super::desktop_overview::desktop_shown,
        );
        let said = opening_said(port, root, (pressed, &what));
        println!(
            "{READ} {what}{}: {said}; Files {}",
            if anew {
                ", the overview's component started anew"
            } else {
                ""
            },
            watched.trim()
        );
        assert!(
            said == OPENED_READY || (anew && said.starts_with(OPENED_AWAITED)),
            "{what}: {said}"
        );
    }
    let _ = super::super::desktop::every_app_stopped(machine, port, key);
    super::super::desktop::as_ada(
        port,
        key,
        &format!("rm -r ~/{SEARCHED_FOLDER}"),
        "the folder was not removed",
    );
}

/// How long [`a_minute_at_rest`] watches the session at rest: a minute,
/// in which the top bar's clock changes once.
const AT_REST_SECONDS: u32 = 60;

/// Fewer wakes than these in [`AT_REST_SECONDS`] -- ten a second -- tell a
/// process at rest from one that draws: a frame drawn at each of a 60 Hz
/// screen's blanks wakes it 3,600 times in a minute.
const WAKES_AT_REST: u64 = 600;

/// What root's script says of the compositor's process and the overview's
/// component's over [`AT_REST_SECONDS`]: for each, how often its main
/// thread was switched from -- each wake of its loop, voluntary or not --
/// and the clock ticks of processor time all its threads took, two
/// numbers; `- -` for a unit that ran no process, or not the same one
/// throughout.
fn at_rest_script() -> String {
    format!(
        "counts() {{ for pid in $(systemctl show --property=MainPID --value \
         atomos-desktop.service) $(systemctl show --property=MainPID --value {}); do \
           if [ \"$pid\" -gt 0 ] && [ -r /proc/$pid/stat ]; then \
             printf '%s %s %s ' $pid \
               $(awk '/ctxt_switches/ {{ n += $2 }} END {{ print n }}' /proc/$pid/status) \
               $(awk '{{ print $14 + $15 }}' /proc/$pid/stat); \
           else printf '0 - - '; fi; \
         done; }}; \
         before=$(counts); sleep {AT_REST_SECONDS}; after=$(counts); \
         echo \"$before|$after\" | awk -F'|' '{{ split($1, b, \" \"); split($2, a, \" \"); \
           for (i = 1; i <= 4; i += 3) {{ \
             if (b[i] == 0 || b[i] != a[i]) printf \"- - \"; \
             else printf \"%d %d \", a[i + 1] - b[i + 1], a[i + 2] - b[i + 2]; \
           }} print \"\" }}'",
        unit("overview")
    )
}

/// A minute of the session at rest, as [`at_rest_script`] reads it: the
/// compositor's and the overview's component's wakes and processor time,
/// none for a process that was not there throughout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AtRest {
    /// The compositor's main thread's wakes, and its process's clock ticks.
    compositor: Option<(u64, u64)>,
    /// The overview's component's.
    overview: Option<(u64, u64)>,
}

/// [`AT_REST_SECONDS`] of the session at rest, read ([`AtRest`]).
fn a_minute_at_rest(port: u16, root: &Path) -> AtRest {
    let said = as_root(port, root, &at_rest_script());
    let counted: Vec<Option<u64>> = said
        .split_whitespace()
        .map(|count| {
            (count != "-").then(|| {
                count
                    .parse()
                    .unwrap_or_else(|_| panic!("a minute at rest: {said}"))
            })
        })
        .collect();
    match *counted.as_slice() {
        [compositor_woke, compositor_ran, overview_woke, overview_ran] => AtRest {
            compositor: compositor_woke.zip(compositor_ran),
            overview: overview_woke.zip(overview_ran),
        },
        _ => panic!("a minute at rest: {said}"),
    }
}

/// Verifies: R22.29. Technique: scenario. Oracle: observation -- the
/// kernel's count of each process's switches and processor time.
///
/// What the overview held ready costs the session at rest (the review of
/// 2026-12-29: the power figure): a minute with every app stopped, the
/// component held ready since its start and hidden -- its frame callbacks
/// answered though nobody sees it (R22.29) --, and a minute with it
/// stopped, as the session was before it was held ready until the first
/// Super. Held ready, it wakes fewer than [`WAKES_AT_REST`] times, and the
/// compositor fewer than that more than without it: neither draws for
/// it. The figures are printed (measurement 0193). The component is
/// started again last, and waited for held ready.
pub(crate) fn the_overview_held_ready_costs_nothing_at_rest(
    machine: &Machine,
    port: u16,
    (key, root): (&Path, &Path),
) {
    let _ = super::super::desktop::every_app_stopped(machine, port, key);
    let held = a_minute_at_rest(port, root);
    stopped_and_held(port, root, "overview");
    let without = a_minute_at_rest(port, root);
    let started = machine_now(port, root);
    released_and_started(port, root, "overview");
    let served = entry_in_the_journal(
        port,
        root,
        started,
        (&[&COMPOSITOR_SHELL_PART_SERVED], OVERVIEW_SERVED),
        Timeout::Answer.duration(),
    );
    held_ready_since(port, root, served, Timeout::Boot.duration());
    println!(
        "{READ} {AT_REST_SECONDS} s at rest, (wakes, clock ticks): the overview's component held \
         ready {held:?}; stopped {without:?}"
    );
    let (Some(compositor_held), Some(compositor_without), Some(overview), None) = (
        held.compositor,
        without.compositor,
        held.overview,
        without.overview,
    ) else {
        panic!("not each process read as it was: held ready {held:?}, stopped {without:?}")
    };
    assert!(
        overview.0 < WAKES_AT_REST && compositor_held.0 < compositor_without.0 + WAKES_AT_REST,
        "held ready {held:?}, stopped {without:?}"
    );
}

// SPDX-License-Identifier: Apache-2.0

//! What nobody sees costs nothing (rules R22.29, roadmap M22.827; findings
//! speed-r12-2 and speed-r23-1): `vkcube` on the desktop machine's software
//! Vulkan (lavapipe), in immediate mode (`--present_mode 0`) -- a client
//! drawing by its own clock, as a player or a game does, waiting for no
//! frame callback, its buffers shared memory -- beneath the Text Editor
//! maximised over it, with its window on a workspace not shown, and
//! minimised. In each, the compositor's attribution of its frames
//! (`atomos_compositor::attribution`, said at debug priority in the
//! diagnostic record from the compositor's start, the machine's image
//! raising the desktop's detail, decision 0352) counts the cube's commits,
//! the frames drawn or found unchanged for them and the bytes read from its
//! buffers: no frame and no byte for a commit nobody sees, and no frame the
//! heads drew or found unchanged that the attribution charges to no other
//! client and not to the pointer ([`judged_hidden`], the budgets
//! `unseen-frames-per-hidden-commit` and
//! `unseen-bytes-read-per-hidden-commit` of `ci/budgets.tsv`).
//!
//! **Damage nobody sees.** The cube damages only the six eighths in the
//! middle of its window (`--incremental_present`, which Mesa's Wayland
//! presentation turns into `wl_surface.damage_buffer`). With the editor
//! floating, dragged over all of the window but its top rows, the cube is
//! seen and none of its damage is: no frame is drawn or found unchanged for
//! its damage and no byte read (the budget
//! `unseen-frames-per-hidden-damage-commit`).
//!
//! **Pictures before counts.** Each hidden phase is first seen on the
//! screen -- the editor over the whole desktop below the bar, the cube's
//! top rows above the editor, or the empty desktop --, still, and the
//! picture taken as it began is the picture taken once its counts are
//! read: nothing of the cube moved on the screen while they were counted.
//! Uncovered, the screen moves again -- the cube's newest pixels, not the
//! last ones it showed. Beneath the editor tiled to the left half, the
//! cube is seen in part, and read, drawn and moving there.
//!
//! **Which intervals.** The attribution says an entry for each ten seconds
//! from its first count; the cube commits without end, so the entries of
//! a phase follow each other. The first entry after a phase began may have
//! begun before it, and is left out; the next [`INTERVALS`] are the
//! phase's. No time is judged: what is counted is counted by the
//! compositor, over intervals it measured.

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::cell::Cell;
use std::path::Path;

use atomos_palette::BACKGROUND;
use atomos_testkit::qemu::{Machine, PoweredOn};
use atomos_testkit::screen::{Button, Picture, Region};

use super::desktop::{
    BAR_HEIGHT, DesktopMachine, SCREEN, a_desktop_machine_raised_with, as_ada, as_ada_until,
    below_the_bar, first_screen_that, her_settings_for_the_pictures, settled,
};
use super::desktop_apps::opened;
use super::desktop_logout::{RECORD, focused};
use super::desktop_rest::{Attributed, Source, attribution_followed, header_of, record_cursor};

/// The packages the machine carries beside the desktop's: `socat`, as
/// every desktop machine of the tests, and the cube with the software
/// Vulkan it draws on (lavapipe).
const PACKAGES: [&str; 3] = ["socat", "vulkan-tools", "mesa-vulkan-drivers"];

/// The cube's unit in `ada`'s service manager.
const CUBE: &str = "atomos-test-cube";

/// The bound of the cube's unit: every phase's intervals and steps, with
/// room, after which its service manager stops it should the test not.
const CUBE_BOUND_S: u32 = 1200;

/// The cube, as the attribution names its client: by the application's
/// id its window claims, which is empty (read from the machine's journal,
/// 2027-01-01): `vkcube` sets none of its own.
const CUBE_CLAIMED: &str = "claimed=\"\"";

/// The Text Editor, the window that covers the cube.
const EDITOR: &str = "de.ts13.atomos.TextEditor";

/// The entries of the attribution each phase counts: twenty seconds of
/// the cube's commits.
const INTERVALS: usize = 2;

/// The least commits of the cube a hidden phase counts: a cube that drew
/// nothing proves nothing. On the two-processor guest, lavapipe drew the
/// cube at about ten frames a second.
const LEAST_COMMITS: u64 = 20;

/// The share of the desktop below the bar the empty desktop's background
/// covers, as the pacing claim holds it.
const EMPTY: f64 = 0.99;

/// The rows at the top of the cube's window the editor, dragged over the
/// rest, leaves seen: fewer than the eighth of its height above the part
/// `--incremental_present` damages (the cube's six eighths in the middle,
/// `vkcube`'s `demo_draw`), so that every commit's damage lies beneath
/// the editor while the window is seen.
const STRIP: usize = 40;

/// The slack a pixel of the seen strip may take from the cube's own
/// colour: the editor's shadow falls over the strip's lowest rows.
const SHADOWED: u8 = 24;

/// Where a window floats, as the record of what the person sees keeps
/// it: its place from the screen's top left corner and its size, in
/// logical pixels, which on the test machine's screen are its pixels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Floating {
    /// Its left edge.
    x: i64,
    /// Its top edge.
    y: i64,
    /// Its width.
    width: i64,
    /// Its height.
    height: i64,
}

/// Where the record `said` keeps the first window of `app` floating, where
/// it floats: none where the record keeps no such window, or keeps it
/// laid out.
fn floating_of(said: &str, app: &str) -> Option<Floating> {
    let record = atomos_json::from_str::<atomos_json::Value>(said.trim()).ok()?;
    let slot = &record["entries"]
        .as_array()?
        .iter()
        .find(|entry| entry["identity"]["application"]["app_id"] == app)?["slots"][0];
    (slot["arrangement"] == "floating").then_some(Floating {
        x: slot["x"].as_i64()?,
        y: slot["y"].as_i64()?,
        width: slot["width"].as_i64()?,
        height: slot["height"].as_i64()?,
    })
}

/// Where the editor floating at `editor` goes to cover the cube's window at
/// `cube`, a region of the screen: centred across it, its top [`STRIP`]
/// rows below the window's; none where it cannot cover the rest there --
/// narrower than the window, too short, or reaching past the screen.
fn placed_over(editor: Floating, cube: Region) -> Option<(i64, i64)> {
    let [left, top, right, bottom] =
        [cube.left, cube.top, cube.right, cube.bottom].map(|edge| i64::try_from(edge).ok());
    let (left, top, right, bottom) = (left?, top?, right?, bottom?);
    let (width, height) = (right - left + 1, bottom - top + 1);
    let strip = i64::try_from(STRIP).ok()?;
    let x = left - (editor.width - width) / 2;
    let y = top + strip;
    let fits = editor.width >= width
        && y + editor.height > bottom
        && x >= 0
        && x + editor.width <= i64::from(SCREEN.0)
        && y + editor.height <= i64::from(SCREEN.1)
        && strip < height / 8;
    fits.then_some((x, y))
}

/// The desktop machine of [`super::desktop`], built in `at` with
/// [`PACKAGES`], the desktop's detail raised by its image, so that its
/// compositor attributes its frames, and powered on: its session, `ada`
/// logging in by the key it was built with.
pub(crate) fn a_desktop_machine_with_the_cube_attributed(at: &Path) -> PoweredOn<DesktopMachine> {
    a_desktop_machine_raised_with(at, &PACKAGES)
}

/// What the attribution counted of the commits of surfaces nobody saw, or
/// of damage nobody saw: their commits, the frames counted for what
/// nobody saw, drawn or found unchanged, the bytes read from their
/// buffers, and the frames the heads dispatched that nothing the phase
/// allows accounts for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct Hidden {
    /// The commits.
    pub(crate) commits: u64,
    /// The frames counted for what nobody saw.
    pub(crate) frames: u64,
    /// The bytes read for them.
    pub(crate) read: u64,
    /// The frames the heads drew or found unchanged past those the
    /// attribution charges to the pointer or to what the phase allows:
    /// those counted for what nobody saw, and any frame a hidden commit
    /// caused without charging it to its surface.
    pub(crate) stray: u64,
}

/// The frames of `entry` the heads drew or found unchanged past the
/// pointer's and `allowed`: those the screen, still through a phase, was
/// drawn for by no cause the phase allows. A frame charged to two causes
/// is taken off twice, so a stray frame may hide behind another client's
/// frame; none hides where nothing else draws.
fn stray(entry: &Attributed, allowed: u64) -> u64 {
    (entry.drawn + entry.unchanged).saturating_sub(entry.own[0] + allowed)
}

/// What `entries` counted of the sources of `client` nobody saw: each
/// source the attribution says was not seen at any frame counted for it.
/// Every frame of another client is allowed; none of `client`'s, seen or
/// not, is.
pub(crate) fn hidden_counts(entries: &[Attributed], client: &str) -> Hidden {
    entries.iter().fold(Hidden::default(), |mut hidden, entry| {
        let mut allowed = 0;
        for source in &entry.sources {
            if source.client != client {
                allowed += source.frames;
            } else if !source.seen {
                hidden.commits += source.commits;
                hidden.frames += source.frames;
                hidden.read += source.read;
            }
        }
        hidden.stray += stray(entry, allowed);
        hidden
    })
}

/// What `entries` counted of the sources of `client`, seen but its damage
/// not: its commits, the frames counted for its damage and the bytes read
/// from its buffers. The frames for its callbacks are allowed, as are
/// every frame of another client.
pub(crate) fn hidden_damage_counts(entries: &[Attributed], client: &str) -> Hidden {
    entries.iter().fold(Hidden::default(), |mut hidden, entry| {
        let mut allowed = 0;
        for source in &entry.sources {
            if source.client == client {
                hidden.commits += source.commits;
                hidden.frames += source.damage;
                hidden.read += source.read;
                allowed += source.frames - source.damage;
            } else {
                allowed += source.frames;
            }
        }
        hidden.stray += stray(entry, allowed);
        hidden
    })
}

/// The budgets' judgement of `hidden`: no frame and no byte read for any
/// commit nobody saw, and no frame drawn for nothing allowed, over at
/// least `least` commits; else what failed.
pub(crate) fn judged_hidden(hidden: Hidden, least: u64) -> Result<(), String> {
    if hidden.commits < least {
        return Err(format!(
            "{} hidden commits, fewer than the {least} a judgement needs",
            hidden.commits
        ));
    }
    if hidden.frames > 0 || hidden.read > 0 || hidden.stray > 0 {
        return Err(format!(
            "{} frames and {} bytes read for {} hidden commits, and {} frames charged to \
             nothing allowed, where none are allowed",
            hidden.frames, hidden.read, hidden.commits, hidden.stray
        ));
    }
    Ok(())
}

/// The sources of the cube in `entries`, seen, with the frames counted
/// for them and the bytes read.
fn seen_counts(entries: &[Attributed]) -> (u64, u64) {
    entries
        .iter()
        .flat_map(|entry| &entry.sources)
        .filter(|source| source.client == CUBE_CLAIMED && source.seen)
        .fold((0, 0), |(frames, read), source: &Source| {
            (frames + source.frames, read + source.read)
        })
}

/// The [`INTERVALS`] entries of the attribution after the first that
/// follows `cursor`, printed under `what`.
fn attributed_in_phase(port: u16, root: &Path, cursor: &str, what: &str) -> Vec<Attributed> {
    let entries = attribution_followed(port, root, cursor, what, |entries| {
        let taken: Vec<Attributed> = entries.skip(1).take(INTERVALS).collect();
        (taken.len() == INTERVALS).then_some(taken)
    });
    println!("{what}: {entries:?}");
    entries
}

/// The desktop below the bar, as `machine` shows it now.
fn desktop_now(machine: &Machine) -> Picture {
    below_the_bar(
        &machine
            .screen()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
        BAR_HEIGHT,
    )
}

/// Presses `keys` together on `machine`.
fn chord(machine: &Machine, keys: &[&str]) {
    machine
        .press_together(keys)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
}

/// A hidden phase of `machine`, which `shown` says the screen shows: its
/// picture first, then its counts, as `counted` counts them, judged, then
/// the same picture again.
fn hidden_phase(
    machine: &Machine,
    (port, root): (u16, &Path),
    what: &str,
    shown: impl Fn(&Picture) -> bool,
    counted: impl Fn(&[Attributed]) -> Hidden,
) -> Hidden {
    first_screen_that(machine, what, |picture| {
        shown(&below_the_bar(picture, BAR_HEIGHT))
    });
    // Still once what hid the cube came -- a window's maximising moves a
    // few frames after it first covers the desktop.
    let begun = below_the_bar(&settled(machine, what), BAR_HEIGHT);
    assert!(shown(&begun), "{what}: not shown once still");
    let cursor = record_cursor(port, root);
    let entries = attributed_in_phase(port, root, &cursor, what);
    let ended = desktop_now(machine);
    assert_eq!(
        begun.differing(&ended, 2),
        Some(0),
        "{what}: the screen moved while the cube's commits were counted"
    );
    let hidden = counted(&entries);
    println!("{what}: {hidden:?}");
    if let Err(why) = judged_hidden(hidden, LEAST_COMMITS) {
        panic!("{what}: {why}: {entries:?}");
    }
    hidden
}

/// Waits until the screen of `machine` shows the desktop below the bar
/// moving -- two pictures differing, each from `before` and the second
/// from the first --, said as `what`: the cube drawing its newest pixels.
fn cube_moving(machine: &Machine, before: &Picture, what: &str) -> Picture {
    let first = below_the_bar(
        &first_screen_that(machine, what, |picture| {
            below_the_bar(picture, BAR_HEIGHT).differing(before, 2) != Some(0)
        }),
        BAR_HEIGHT,
    );
    below_the_bar(
        &first_screen_that(machine, what, |picture| {
            below_the_bar(picture, BAR_HEIGHT).differing(&first, 2) != Some(0)
        }),
        BAR_HEIGHT,
    )
}

/// The cube's window on the desktop below the bar: where the desktop
/// moving, as `machine` shows it, differs from `empty`, the same in two
/// pictures that follow each other -- once the window's opening has ended.
fn cube_window(machine: &Machine, empty: &Picture) -> Region {
    let before: Cell<Option<Region>> = Cell::new(None);
    let shown = first_screen_that(machine, "the cube's window still", |picture| {
        let region = below_the_bar(picture, BAR_HEIGHT)
            .changed(empty)
            .map(|(_, region)| region);
        region.is_some() && before.replace(region) == region
    });
    below_the_bar(&shown, BAR_HEIGHT)
        .changed(empty)
        .map_or_else(
            || panic!("the cube's window is not shown"),
            |(_, region)| region,
        )
}

/// Presses shift, a press that asks nothing, and reads the record of what
/// the person sees, as `ada` through `port` with `key`, until `done` says it
/// holds what is waited for, said as `what`: the record holds still from a
/// window's change until the next press.
fn record_once_pressed(
    machine: &Machine,
    (port, key): (u16, &Path),
    what: &str,
    done: impl Fn(&str) -> bool,
) -> String {
    machine
        .press(&["shift"])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    as_ada_until(
        port,
        key,
        &format!("cat {RECORD} 2>/dev/null; true"),
        what,
        done,
    )
}

/// The editor of `machine`, floating as it opened, dragged over the cube's
/// window at `cube` but for its top [`STRIP`] rows: every commit of the
/// cube damages only rows beneath it. The cube is seen and its damage is
/// not: no frame is drawn or found unchanged for the damage and no byte
/// read, the cube's strip and the editor's place still on the screen.
fn damage_beneath_the_editor(
    machine: &Machine,
    (port, key, root): (u16, &Path, &Path),
    cube: Region,
    colour: [u8; 3],
) -> Hidden {
    let record = record_once_pressed(
        machine,
        (port, key),
        "the record never said where the editor floats",
        |said| floating_of(said, EDITOR).is_some(),
    );
    let editor = floating_of(&record, EDITOR)
        .unwrap_or_else(|| panic!("the record keeps no place of the editor: {record}"));
    let on_screen = Region {
        top: cube.top + BAR_HEIGHT,
        bottom: cube.bottom + BAR_HEIGHT,
        ..cube
    };
    let (x, y) = placed_over(editor, on_screen).unwrap_or_else(|| {
        panic!("the editor floating at {editor:?} cannot cover the cube at {on_screen:?}")
    });
    // Taken by its header bar a quarter across: clear of its buttons at
    // the left end and its title in the middle.
    let grip = |left: i64, top: i64| {
        let at =
            |value: i64| u32::try_from(value).unwrap_or_else(|_| panic!("{value} off the screen"));
        (at(left + editor.width / 4), at(top + 22))
    };
    atomos_testkit::screen::drag(
        &mut machine.monitor().expect("QMP"),
        grip(editor.x, editor.y),
        grip(x, y),
        SCREEN,
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    record_once_pressed(
        machine,
        (port, key),
        "the record never said the editor dragged over the cube",
        |said| floating_of(said, EDITOR).is_some_and(|floating| (floating.x, floating.y) == (x, y)),
    );
    let strip = Region {
        bottom: cube.top + STRIP - 1,
        ..cube
    };
    let beneath = Region {
        top: cube.top + STRIP,
        ..cube
    };
    hidden_phase(
        machine,
        (port, root),
        "the cube's damage beneath the editor",
        |desktop| {
            desktop.part(strip).share_of(colour, SHADOWED) > 0.5
                && desktop.part(beneath).share_of(colour, 2) < 0.01
        },
        |entries| hidden_damage_counts(entries, CUBE_CLAIMED),
    )
}

/// The cube draws by its own clock on the screen of `machine`, reached
/// through `port` with `ada`'s `key` and root's `root`, and is covered, its
/// damage alone covered, its window put on a workspace not shown and
/// minimised in turn: in each, no frame is drawn or found unchanged and no
/// byte read for what nobody sees, and uncovered, it shows its newest
/// pixels. Seen in part beside the editor, it is read and drawn.
pub(crate) fn a_cube_drawing_by_its_clock_costs_nothing_unseen(
    machine: &Machine,
    port: u16,
    (key, root): (&Path, &Path),
) {
    her_settings_for_the_pictures(machine, port, key);
    let empty = desktop_now(machine);
    as_ada(
        port,
        key,
        &format!(
            "systemd-run --user --collect --unit={CUBE} -p RuntimeMaxSec={CUBE_BOUND_S} \
             vkcube --wsi wayland --present_mode 0 --incremental_present"
        ),
        "the cube started",
    );
    cube_moving(machine, &empty, "the cube drawing");
    let cube = cube_window(machine, &empty);
    let (colour, _) = desktop_now(machine).part(cube).commonest();
    // The editor opened over it, floating.
    opened(port, key, &[EDITOR]);
    let read = format!("cat {RECORD} 2>/dev/null; true");
    let record = record_once_pressed(
        machine,
        (port, key),
        "the record never said the editor's window open",
        |said| header_of(said, EDITOR).is_some(),
    );
    // Opened by the session, not by the person's launcher, it is shown
    // without the focus: clicked on its header bar, it takes it.
    let header = header_of(&record, EDITOR)
        .unwrap_or_else(|| panic!("the record keeps no place of the editor: {record}"));
    atomos_testkit::screen::click(
        &mut machine.monitor().expect("QMP"),
        header,
        SCREEN,
        Button::Left,
        1,
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    as_ada_until(
        port,
        key,
        &read,
        "the record never said the editor has the focus",
        |said| focused(said).as_deref() == Some(EDITOR),
    );
    // Its damage alone covered: the editor dragged over all of the cube's
    // window but its top rows.
    let damage = damage_beneath_the_editor(machine, (port, key, root), cube, colour);
    // Covered: the editor maximised.
    chord(machine, &["meta_l", "up"]);
    let covered = hidden_phase(
        machine,
        (port, root),
        "the cube covered",
        |desktop| desktop.share_of(BACKGROUND, 2) < 0.01,
        |entries| hidden_counts(entries, CUBE_CLAIMED),
    );
    // Seen in part: the editor tiled to the left half.
    chord(machine, &["meta_l", "left"]);
    let before = desktop_now(machine);
    cube_moving(machine, &before, "the cube seen in part");
    let cursor = record_cursor(port, root);
    let entries = attributed_in_phase(port, root, &cursor, "the cube seen in part");
    let (frames, read) = seen_counts(&entries);
    assert!(
        frames > 0 && read > 0,
        "the cube seen in part was drawn ({frames} frames) and read ({read} bytes): {entries:?}"
    );
    // The editor minimised: the cube alone on the workspace, then the next
    // workspace shown, empty.
    chord(machine, &["meta_l", "h"]);
    chord(machine, &["meta_l", "pgdn"]);
    let elsewhere = hidden_phase(
        machine,
        (port, root),
        "the cube on a workspace not shown",
        |desktop| desktop.share_of(BACKGROUND, 2) > EMPTY,
        |entries| hidden_counts(entries, CUBE_CLAIMED),
    );
    chord(machine, &["meta_l", "pgup"]);
    cube_moving(machine, &empty, "the cube shown again, its newest pixels");
    // Minimised: clicked for the focus, then Super+H.
    atomos_testkit::screen::click(
        &mut machine.monitor().expect("QMP"),
        (SCREEN.0 / 2, SCREEN.1 / 2),
        SCREEN,
        Button::Left,
        1,
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    chord(machine, &["meta_l", "h"]);
    let minimised = hidden_phase(
        machine,
        (port, root),
        "the cube minimised",
        |desktop| desktop.share_of(BACKGROUND, 2) > EMPTY,
        |entries| hidden_counts(entries, CUBE_CLAIMED),
    );
    println!(
        "MEASURED 0600 covered {covered:?}; its damage beneath the editor {damage:?}; \
         on a workspace not shown {elsewhere:?}; minimised {minimised:?}; seen in part \
         {frames} frames, {read} bytes read"
    );
    as_ada(
        port,
        key,
        &format!("systemctl --user stop {CUBE}"),
        "the cube stopped",
    );
}

#[cfg(test)]
mod tests {
    use atomos_testkit::screen::Region;

    use super::{
        Attributed, Floating, Hidden, Source, floating_of, hidden_counts, hidden_damage_counts,
        judged_hidden, placed_over,
    };

    /// A source of `client`, `seen` or not, with its commits, its frames for
    /// its damage and for its callbacks, and its bytes read.
    fn source(
        client: &str,
        seen: bool,
        (commits, damage, callback, read): (u64, u64, u64, u64),
    ) -> Source {
        Source {
            client: client.to_owned(),
            surface: "xdg_toplevel_wl_surface@3".to_owned(),
            seen,
            commits,
            frames: damage + callback,
            damage,
            read,
        }
    }

    /// An entry of ten seconds whose heads drew `drawn` frames and found
    /// `unchanged` unchanged, `pointer` of them the pointer's, with
    /// `sources`.
    fn entry((drawn, unchanged, pointer): (u64, u64, u64), sources: Vec<Source>) -> Attributed {
        Attributed {
            interval_us: 10_000_000,
            drawn,
            unchanged,
            own: [pointer, 0, 0],
            sources,
        }
    }

    /// Verifies: M22.827 (the budgets' instrument). Technique: partition
    /// of the sources -- the cube's unseen, the cube's seen, another
    /// client's unseen -- and of the heads' frames -- the pointer's,
    /// another client's, the cube's seen, none's. Oracle: specification --
    /// only the cube's sources nobody saw are counted, summed over the
    /// entries, and every frame neither the pointer's nor another client's
    /// is stray.
    #[test]
    fn the_hidden_counts_are_the_cube_s_sources_nobody_saw() {
        let cube = super::CUBE_CLAIMED;
        let entries = [
            entry(
                (2, 1, 1),
                vec![
                    source(cube, false, (100, 0, 0, 0)),
                    source("role=overview", false, (3, 1, 1, 4096)),
                ],
            ),
            entry(
                (7, 0, 0),
                vec![
                    source(cube, false, (90, 1, 0, 64)),
                    source(cube, true, (5, 5, 0, 9)),
                ],
            ),
        ];
        assert_eq!(
            hidden_counts(&entries, cube),
            Hidden {
                commits: 190,
                frames: 1,
                read: 64,
                stray: 7,
            }
        );
    }

    /// Verifies: M22.827 (the budgets' instrument, rule 5). Technique:
    /// partition of the cube's frames -- for its damage, for its callbacks
    /// -- and of the heads' frames. Oracle: specification -- the cube's
    /// commits, seen or not, are counted, its damage's frames judged, its
    /// callbacks' allowed, and a frame charged to nothing is stray.
    #[test]
    fn the_hidden_damage_counts_are_the_cube_s_damage_frames_beside_its_callbacks() {
        let cube = super::CUBE_CLAIMED;
        let entries = [
            entry(
                (0, 3, 0),
                vec![
                    source(cube, true, (50, 0, 2, 0)),
                    source("role=panel", true, (1, 1, 0, 0)),
                ],
            ),
            // Four frames, the pointer's one: the two for the cube's damage
            // and one charged to nothing are stray.
            entry((4, 0, 1), vec![source(cube, false, (40, 2, 0, 128))]),
        ];
        assert_eq!(
            hidden_damage_counts(&entries, cube),
            Hidden {
                commits: 90,
                frames: 2,
                read: 128,
                stray: 3,
            }
        );
    }

    /// Verifies: M22.827 (the budgets' breaker). Technique: boundary --
    /// one frame, one byte, one frame charged to nothing, one commit too
    /// few. Oracle: specification -- the budgets hold no frame and no byte
    /// a hidden commit and no frame a hidden commit caused unattributed,
    /// over enough commits to judge.
    #[test]
    fn a_hidden_commit_drawn_or_read_fails_the_gate() {
        let clean = Hidden {
            commits: 20,
            frames: 0,
            read: 0,
            stray: 0,
        };
        assert_eq!(judged_hidden(clean, 20), Ok(()));
        for failing in [
            Hidden { frames: 1, ..clean },
            Hidden { read: 1, ..clean },
            Hidden { stray: 1, ..clean },
            Hidden {
                commits: 19,
                ..clean
            },
        ] {
            assert!(judged_hidden(failing, 20).is_err(), "{failing:?}");
        }
        // A frame a hidden commit caused with nothing charged for it: the
        // heads dispatched it, no source and not the pointer took it.
        let unattributed = [entry(
            (0, 1, 0),
            vec![source(super::CUBE_CLAIMED, false, (20, 0, 0, 0))],
        )];
        assert!(judged_hidden(hidden_counts(&unattributed, super::CUBE_CLAIMED), 20).is_err());
    }

    /// Verifies: M22.827 (the budgets' breaker, rule 5). Technique:
    /// boundary -- one frame for the cube's damage where its callbacks'
    /// frames are allowed. Oracle: specification -- the budget holds no
    /// frame a commit whose damage nobody sees.
    #[test]
    fn a_hidden_damage_composed_fails_the_gate() {
        let cube = super::CUBE_CLAIMED;
        let answered = [entry((0, 1, 0), vec![source(cube, true, (20, 0, 1, 0))])];
        assert_eq!(
            judged_hidden(hidden_damage_counts(&answered, cube), 20),
            Ok(())
        );
        let composed = [entry((1, 0, 0), vec![source(cube, true, (20, 1, 0, 0))])];
        assert!(judged_hidden(hidden_damage_counts(&composed, cube), 20).is_err());
    }

    /// Verifies: M22.827. Technique: example, and partition of the
    /// editor's slot (floating, laid out) and of the record (the app
    /// there, not there, not a record). Oracle: the compositor's record
    /// (`restoration::Layout`), as its keeper writes it.
    #[test]
    fn a_floating_window_s_place_reads_from_the_record() {
        let record = |arrangement: &str| {
            format!(
                r#"{{"entries":[{{"identity":{{"application":{{"app_id":"de.ts13.atomos.TextEditor"}}}},"slots":[{{"x":290,"y":156,"width":700,"height":520,"arrangement":"{arrangement}"}}]}}]}}"#
            )
        };
        assert_eq!(
            floating_of(&record("floating"), super::EDITOR),
            Some(Floating {
                x: 290,
                y: 156,
                width: 700,
                height: 520
            })
        );
        assert_eq!(floating_of(&record("maximised"), super::EDITOR), None);
        assert_eq!(floating_of(&record("floating"), "org.example.Other"), None);
        assert_eq!(floating_of("not a record", super::EDITOR), None);
    }

    /// Verifies: M22.827. Technique: example, and boundary of each bound
    /// -- as wide as the window, one row short, at the screen's bottom.
    /// Oracle: arithmetic -- the window of 500 centred in the work area of
    /// the test machine's screen, the editor of 700 by 520.
    #[test]
    fn the_editor_goes_over_the_cube_s_window_below_its_strip() {
        let cube = Region {
            left: 390,
            top: 198,
            right: 889,
            bottom: 697,
        };
        let editor = |width, height| Floating {
            x: 290,
            y: 156,
            width,
            height,
        };
        assert_eq!(placed_over(editor(700, 520), cube), Some((290, 238)));
        assert_eq!(placed_over(editor(500, 460), cube), Some((390, 238)));
        // Narrower than the window, or short of its bottom row.
        assert_eq!(placed_over(editor(499, 520), cube), None);
        assert_eq!(placed_over(editor(700, 459), cube), None);
        // Past the screen's bottom.
        assert_eq!(placed_over(editor(700, 563), cube), None);
        assert_eq!(placed_over(editor(700, 562), cube), Some((290, 238)));
        // A window so short its strip reaches its damage.
        let short = Region {
            bottom: 198 + 319,
            ..cube
        };
        assert_eq!(placed_over(editor(700, 520), short), None);
    }
}

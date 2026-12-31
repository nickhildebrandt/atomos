// SPDX-License-Identifier: Apache-2.0

//! The desktop at rest, every app of the session open and nobody at the
//! seat (roadmap M22.426), in the test laptop's case (image r7): the System
//! Monitor raised on its Resources page, its values changing each sample,
//! and the pointer resting over it. The compositor's own attribution of its
//! frames (`atomos_compositor::attribution`, said as a debug line of its
//! own, [`ATTRIBUTED`], in the diagnostic record) -- said
//! from the compositor's start where the image's `diagnostics` block raises
//! the desktop (decision 0352; `super::desktop::a_desktop_machine_raised`),
//! which no machine does unless asked -- counts, over a rest between two turns of the bar's minute
//! that follow each other, the
//! caret's blink off ([`CARET_BLINK`]), no frame but those an app must show
//! -- the bar's clock at the turn of a minute, the System Monitor's window
//! at each of its samples where any of it is seen -- and no frame of the
//! compositor's own. Before it, the attribution is held to what it
//! must see: the overview opened by Super is counted as the compositor's
//! animation.
//!
//! The rest begins and ends at an event, the bar's frame at the turn of its
//! minute as the attribution says it -- the second and the third turn after
//! the pointer rests, so that no interval of the rest began before it
//! rested --, and each allowance is computed from
//! the intervals the compositor measured: no verdict waits on the wall
//! clock. The rest's verdict ([`drawn_past_what_must_be_shown`]) and its
//! bounds ([`rest_between_turns`]) are functions of the entries alone, so
//! that what they refuse is shown by their own tests: a source past its
//! allowance, any other source, any frame of the compositor's own. What
//! breaks the test is the mend it holds: without the kit's stopper of the
//! motion GTK makes up (`atomos_desktop_kit::pointer`), the System
//! Monitor's scrollbar fades in and out under the resting pointer at every
//! sample, and the rest is refused.

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::io::BufRead as _;
use std::path::Path;
use std::process::Stdio;

use atomos_palette::BACKDROP;
use atomos_testkit::qemu::Machine;
use atomos_testkit::screen::Picture;
use atomos_testkit::timeout::Timeout;

use super::desktop::{
    DIAGNOSTIC_RECORD, SCREEN, Setting, as_ada, as_ada_until, first_screen_that, her_setting,
};
use super::desktop_apps::{every_app_opened, open_in, opened};
use super::desktop_logout::{RECORD, focused};
use super::pooled::as_root;

/// The text of the compositor's debug line of its attribution of frames,
/// which the diagnostic record is read by (`MESSAGE=`): the compositor's
/// `session::attributed`'s constant, written again here, since this crate
/// depends on no program of the desktop's (decision 0352: a debug line's
/// message is a constant).
const ATTRIBUTED: &str = "frames attributed to whom they are for";

/// GTK's caret blink, which `ada` has off for the rest:
/// `org.gnome.desktop.interface`'s `cursor-blink`. Blinking, the caret of
/// the field the overview's closing gives the focus back to draws each
/// frame of its fades for ten seconds (`gtk-cursor-blink-timeout`; the
/// Calculator's field drew 1079 frames in them, QEMU, 2026-12-25): a cost
/// of a person's last key and focus, not of the desktop at rest. Off, the
/// test hides that cost: its "nothing at rest" holds for no focused text
/// field in its first ten seconds, whose blink is roadmap M22.428's.
const CARET_BLINK: &str = "/org/gnome/desktop/interface/cursor-blink";

/// The System Monitor, by the application's id its window gives.
const MONITOR: &str = "de.ts13.atomos.SystemMonitor";

/// The bar, by the role of the shell's it was granted, as the attribution
/// names a part of the shell (`atomos_wayland::naming`): under the word
/// `role`, which no app's id is said under.
const BAR: &str = "role=panel";

/// The System Monitor as the attribution names it: by the id its window
/// claims, in the one quoted form of another's text ([`MONITOR`]).
const MONITOR_CLIENT: &str = "claimed=\"de.ts13.atomos.SystemMonitor\"";

/// The System Monitor's page, `current-tab`, by its dconf path.
const MONITOR_PAGE: &str = "/de/ts13/atomos/SystemMonitor/current-tab";

/// The Resources page's colours of memory and of swap, as the System
/// Monitor's settings give them (`memory-colour`, `swap-colour`): its legend
/// and its graph show them, and nothing else the session shows does both.
const MONITOR_COLOURS: [[u8; 3]; 2] = [[0xe0, 0x1b, 0x24], [0x33, 0xd1, 0x7a]];

/// The least share of the screen each of [`MONITOR_COLOURS`] covers where
/// the Resources page shows: a legend's swatch and a graph's line, some
/// 200 pixels of the screen's million.
const MONITOR_SHOWN: f64 = 0.0002;

/// Where the pointer rests: the screen's centre, which the System
/// Monitor's window -- 800 x 720, centred in the work area beneath the bar
/// -- covers with its page.
const RESTING: (u32, u32) = (SCREEN.0 / 2, SCREEN.1 / 2);

/// The System Monitor's sampling intervals as they come: its graphs'
/// (`graph-update-interval`, a second), its processes' (`update-interval`,
/// three) and its file systems' (`disks-interval`, five). Each sample's new
/// values lay the window out, a hidden page's too, and may draw it once:
/// mostly in the graphs' frame, but a sampler whose tick falls apart from
/// it draws a frame of its own (QEMU, 2026-12-25: 62 frames in 60.05 s).
const MONITOR_INTERVALS_US: [i64; 3] = [1_000_000, 3_000_000, 5_000_000];

/// One entry of the attribution ([`ATTRIBUTED`]), as the journal holds it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Attributed {
    /// Its interval, in microseconds.
    pub(crate) interval_us: i64,
    /// The frames the heads drew in it, whatever their cause.
    pub(crate) drawn: u64,
    /// The frames the heads dispatched and found to change nothing.
    pub(crate) unchanged: u64,
    /// The compositor's own frames: the pointer's, animations', the
    /// scene's.
    pub(crate) own: [u64; 3],
    /// Each surface counted: its client, whether it was seen, and its
    /// frames whatever their cause.
    pub(crate) sources: Vec<Source>,
}

/// One surface of an entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Source {
    /// Its client, as the compositor wrote it: the word of who named it,
    /// `=` and the name -- a role's word, or a name another gave in its
    /// quoted form, which no two names share, so that two clients are the
    /// same where their words are.
    pub(crate) client: String,
    /// Its surface.
    pub(crate) surface: String,
    /// Whether it was seen.
    pub(crate) seen: bool,
    /// Its commits.
    pub(crate) commits: u64,
    /// Its frames, drawn and found unchanged, for its damage and its
    /// callbacks.
    pub(crate) frames: u64,
    /// Of them, those for its damage.
    pub(crate) damage: u64,
    /// The bytes read from its buffers.
    pub(crate) read: u64,
}

impl Source {
    /// The surface a line of `ATOMOS_FRAME_SOURCE` names, as the
    /// compositor writes it (`Counted::word`): eight `name=value` words in
    /// their order, and the line's rest its client -- `role=` and a role's
    /// word, or `app=` or `claimed=` and one quoted value, which may hold
    /// spaces, read back whole ([`atomos_terminal_text::unquoted`]).
    fn read(line: &str) -> Option<Self> {
        let mut words = line.splitn(9, ' ');
        let mut word = |name: &str| {
            words
                .next()?
                .strip_prefix(name)?
                .strip_prefix('=')
                .map(str::to_owned)
        };
        let surface = word("surface")?;
        let seen = word("seen")? == "1";
        let commits = word("commits")?.parse::<u64>().ok()?;
        let mut counted = [0; 4];
        for (count, name) in counted.iter_mut().zip([
            "damage-drawn",
            "damage-unchanged",
            "callback-drawn",
            "callback-unchanged",
        ]) {
            *count = word(name)?.parse::<u64>().ok()?;
        }
        let [
            damage_drawn,
            damage_unchanged,
            callback_drawn,
            callback_unchanged,
        ] = counted;
        let damage = damage_drawn + damage_unchanged;
        let read = word("read")?.parse::<u64>().ok()?;
        let client = words.next()?;
        let named = match client.split_once('=')? {
            ("role", role) => {
                !role.is_empty()
                    && role
                        .bytes()
                        .all(|byte| byte.is_ascii_lowercase() || byte == b'-')
            }
            ("app" | "claimed", name) => atomos_terminal_text::unquoted(name).is_some(),
            _ => false,
        };
        named.then(|| Self {
            client: client.to_owned(),
            surface,
            seen,
            commits,
            frames: damage + callback_drawn + callback_unchanged,
            damage,
            read,
        })
    }
}

impl Attributed {
    /// The entry `-o json` writes as `line`: each field a string, a field
    /// said more than once an array of them.
    fn read(line: &str) -> Option<Self> {
        let entry: atomos_json::Value = atomos_json::from_str(line).ok()?;
        let number = |name: &str| entry.get(name)?.as_str()?.parse::<u64>().ok();
        let sources = match entry.get("ATOMOS_FRAME_SOURCE") {
            None => Vec::new(),
            Some(atomos_json::Value::String(one)) => vec![Source::read(one)?],
            Some(atomos_json::Value::Array(many)) => many
                .iter()
                .map(|line| Source::read(line.as_str()?))
                .collect::<Option<Vec<_>>>()?,
            Some(_) => return None,
        };
        Some(Self {
            interval_us: i64::try_from(number("ATOMOS_INTERVAL_US")?).ok()?,
            drawn: number("ATOMOS_FRAMES_DRAWN")?,
            unchanged: number("ATOMOS_FRAMES_UNCHANGED")?,
            own: [
                number("ATOMOS_COMPOSITOR_POINTER")?,
                number("ATOMOS_COMPOSITOR_ANIMATION")?,
                number("ATOMOS_COMPOSITOR_SCENE")?,
            ],
            sources,
        })
    }
}

/// What the desktop drew past what it must show, over entries that
/// together count `rest_us` -- the bar's frames past a frame for each turn
/// of the minute the rest can hold and one more, the System Monitor's past
/// one for each sample of each of its samplers the rest can hold and one
/// more for each ([`MONITOR_INTERVALS_US`]) where it was seen and none
/// where it was not, any frame of any other source, any of the
/// compositor's own --, each said; none where the rest held.
pub(crate) fn drawn_past_what_must_be_shown(entries: &[Attributed], rest_us: i64) -> Vec<String> {
    let minutes = u64::try_from(rest_us / 60_000_000).unwrap_or(0) + 1;
    let samples: u64 = MONITOR_INTERVALS_US
        .iter()
        .map(|interval| u64::try_from(rest_us / interval).unwrap_or(0) + 1)
        .sum();
    let mut by_client: Vec<(String, bool, u64)> = Vec::new();
    let mut own = [0_u64; 3];
    for entry in entries {
        for (sum, frames) in own.iter_mut().zip(entry.own) {
            *sum += frames;
        }
        for source in &entry.sources {
            match by_client
                .iter_mut()
                .find(|(client, _, _)| *client == source.client)
            {
                Some((_, seen, frames)) => {
                    *seen |= source.seen;
                    *frames += source.frames;
                }
                None => by_client.push((source.client.clone(), source.seen, source.frames)),
            }
        }
    }
    let mut past = Vec::new();
    for (client, seen, frames) in by_client {
        let allowed = match client.as_str() {
            BAR => minutes,
            MONITOR_CLIENT if seen => samples,
            _ => 0,
        };
        if frames > allowed {
            past.push(format!(
                "{client} ({}) had {frames} frames, {allowed} allowed",
                if seen { "seen" } else { "not seen" }
            ));
        }
    }
    for (cause, frames) in ["pointer", "animation", "scene"].into_iter().zip(own) {
        if frames > 0 {
            past.push(format!(
                "the compositor drew {frames} frames for its {cause}"
            ));
        }
    }
    past
}

/// Whether the bar drew in `entry`: the turn of its minute.
fn the_bar_turned(entry: &Attributed) -> bool {
    entry
        .sources
        .iter()
        .any(|source| source.client == BAR && source.frames > 0)
}

/// The rest in `entries`, taken as they come: from after the first entry in
/// which the bar drew, a turn of its minute, to the next such entry, which
/// ends it and is taken with it -- a rest between two turns that follow
/// each other, begun and ended by an event. None where `entries` end first.
pub(crate) fn rest_between_turns(
    entries: impl IntoIterator<Item = Attributed>,
) -> Option<Vec<Attributed>> {
    let mut entries = entries.into_iter();
    entries.by_ref().find(the_bar_turned)?;
    let mut rest = Vec::new();
    for entry in entries {
        let ends = the_bar_turned(&entry);
        rest.push(entry);
        if ends {
            return Some(rest);
        }
    }
    None
}

/// How often the session's compositor was woken so far -- the context
/// switches of all its threads, as the kernel counts them in each task's
/// `status` -- and when, by the machine's monotonic clock in seconds, as
/// root reads them.
fn wakeups(port: u16, root: &Path) -> (u64, f64) {
    let said = as_root(
        port,
        root,
        "pid=$(systemctl show --value -p MainPID atomos-desktop.service) && \
         cat /proc/$pid/task/*/status | \
         awk '/^(non)?voluntary_ctxt_switches:/ { woken += $2 } END { print woken }' && \
         cut -d' ' -f1 /proc/uptime",
    );
    let mut lines = said.lines().map(str::trim);
    let woken = lines.next().and_then(|count| count.parse().ok());
    let at = lines.next().and_then(|seconds| seconds.parse().ok());
    woken
        .zip(at)
        .unwrap_or_else(|| panic!("the compositor's wakeups were not read: {said:?}"))
}

/// The journal's cursor now, as root reads it, once journald has stored
/// every entry sent before ([`cursor_in`]).
pub(crate) fn synced_cursor(port: u16, root: &Path) -> String {
    cursor_in(port, root, "")
}

/// The diagnostic record's cursor now, as root reads it, once its journald
/// has stored every entry sent before ([`cursor_in`]).
pub(crate) fn record_cursor(port: u16, root: &Path) -> String {
    cursor_in(port, root, DIAGNOSTIC_RECORD)
}

/// The cursor now of the journal `journal` names -- journalctl's words for
/// it, none for the system's journal -- as root reads it, once its
/// journald has stored every entry sent before: the compositor's entries
/// are datagrams, which journald may not have read when the cursor is
/// asked.
fn cursor_in(port: u16, root: &Path, journal: &str) -> String {
    let said = as_root(
        port,
        root,
        &format!("journalctl {journal} --sync && journalctl {journal} -n 0 --show-cursor --quiet"),
    );
    said.lines()
        .find_map(|line| line.strip_prefix("-- cursor: "))
        .unwrap_or_else(|| panic!("the journal named no cursor: {said}"))
        .trim()
        .to_owned()
}

/// An entry of the attribution as `-o json` writes it, read.
fn entry(line: &str) -> Attributed {
    Attributed::read(line)
        .unwrap_or_else(|| panic!("an entry of the attribution did not read: {line}"))
}

/// What `take` finds in the record's attribution after `record_cursor`,
/// followed over one login, each entry read as journald writes it, as it
/// comes; the follow ended by the machine's own `timeout` at
/// [`Timeout::Boot`], a liveness bound, should `what` not come.
pub(crate) fn attribution_followed<T>(
    port: u16,
    root: &Path,
    cursor: &str,
    what: &str,
    take: impl FnOnce(Box<dyn Iterator<Item = Attributed> + '_>) -> Option<T>,
) -> T {
    let within = Timeout::Boot.duration();
    let mut follow = super::login::ssh_as(
        "root",
        port,
        root,
        &format!(
            "timeout {} journalctl {DIAGNOSTIC_RECORD} --no-pager --quiet -o json \
             --after-cursor='{cursor}' --follow 'MESSAGE={ATTRIBUTED}'",
            within.as_secs()
        ),
    )
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::null())
    .spawn()
    .expect("ssh runs; the effect stage checks that it is installed");
    let said = follow.stdout.take().expect("its output");
    let mut seen = Vec::new();
    let found = take(Box::new(
        std::io::BufReader::new(said)
            .lines()
            .map_while(Result::ok)
            .map(|line| entry(&line))
            .inspect(|entry| seen.push(entry.clone())),
    ));
    let _killed = follow.kill();
    let _ = follow.wait();
    found.unwrap_or_else(|| panic!("{what} did not come within {within:?}: {seen:?}"))
}

/// Whether `picture` shows the System Monitor's Resources page: each of
/// [`MONITOR_COLOURS`] over [`MONITOR_SHOWN`] of the screen.
fn shows_the_resources(picture: &Picture) -> bool {
    MONITOR_COLOURS
        .iter()
        .all(|&colour| picture.share_of(colour, 2) > MONITOR_SHOWN)
}

/// The laptop's case: the System Monitor raised on its Resources page, the
/// pointer resting over it. Stopped and opened again, its window, shown
/// without the focus beneath the window that has it, is clicked by the
/// person on its header bar, left of its view switcher, where the
/// compositor's record of the windows' places says the window is
/// ([`header_of`]): raised and focused, on the page `ada`'s setting names;
/// the pointer is moved to [`RESTING`] and let rest there.
fn the_monitor_raised_under_the_resting_pointer(machine: &Machine, port: u16, key: &Path) {
    let unit = atomos_app_id::app_unit(MONITOR);
    as_ada(
        port,
        key,
        &format!("systemctl --user stop '{unit}'"),
        "the System Monitor could not be stopped",
    );
    // The record of what the person sees holds still from a window's closing
    // until the next press, and the compositor sees the window close a while
    // after its process ended: so Shift alone, a press that asks nothing,
    // comes before each look, until the record names the window no longer.
    // Only then is the app opened again: a record still naming the window
    // closed would be taken for the new one's, and the click meant for it
    // would go to the window that stands there until it shows. The screen
    // does not say it: the focused window may cover the page's colours.
    // Escape: ESC-109.
    let read = format!("cat {RECORD} 2>/dev/null; true");
    let pressed = || {
        machine
            .press(&["shift"])
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    };
    pressed();
    as_ada_until(
        port,
        key,
        &read,
        "the record never said the System Monitor's window closed",
        |said| {
            let open = open_in(said);
            let closed = !open.is_empty() && open.iter().all(|app| app != MONITOR);
            if !closed {
                pressed();
            }
            closed
        },
    );
    // Opened again as a launcher opens it: its unit started without an
    // activation shows no window, the session starting apps on demand.
    opened(port, key, &[MONITOR]);
    let record = as_ada_until(
        port,
        key,
        &read,
        "the record never said the System Monitor's window open",
        |said| open_in(said).iter().any(|app| app == MONITOR),
    );
    let header = header_of(&record, MONITOR)
        .unwrap_or_else(|| panic!("the record keeps no place of the System Monitor: {record}"));
    atomos_testkit::screen::click(
        &mut machine.monitor().expect("QMP"),
        header,
        SCREEN,
        atomos_testkit::screen::Button::Left,
        1,
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    as_ada_until(
        port,
        key,
        &read,
        "the record never said the System Monitor has the focus",
        |said| focused(said).as_deref() == Some(MONITOR),
    );
    first_screen_that(
        machine,
        "the System Monitor raised on its Resources page",
        shows_the_resources,
    );
    atomos_testkit::screen::point(&mut machine.monitor().expect("QMP"), RESTING, SCREEN)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
}

/// A point of the header bar of the window of `app` that the compositor's
/// record `said` keeps the place of: 100 columns in from its left edge, 22
/// rows down -- in the System Monitor's, between its edge and its view
/// switcher, which it centres -- where the record says so.
pub(crate) fn header_of(said: &str, app: &str) -> Option<(u32, u32)> {
    let record = atomos_json::from_str::<atomos_json::Value>(said.trim()).ok()?;
    let slot = record["entries"]
        .as_array()?
        .iter()
        .find(|entry| entry["identity"]["application"]["app_id"] == app)?["slots"][0]
        .clone();
    let x = u32::try_from(slot["x"].as_i64()?).ok()?;
    let y = u32::try_from(slot["y"].as_i64()?).ok()?;
    Some((x + 100, y + 22))
}

/// The desktop at rest, every app of the kit opened ([`every_app_opened`]): the
/// attribution held to the overview's animation, then the System Monitor
/// raised under the resting pointer, and a rest between two turns of the
/// bar's minute in which the desktop draws nothing it need not
/// ([`drawn_past_what_must_be_shown`]).
pub(crate) fn the_desktop_draws_nothing_it_need_not_at_rest(
    machine: &Machine,
    port: u16,
    (key, root): (&Path, &Path),
) {
    let units = every_app_opened(machine, port, key);
    her_setting(port, key, CARET_BLINK, Setting::Boolean(false));
    her_setting(port, key, MONITOR_PAGE, Setting::String("resources"));
    // The attribution sees what moves: the overview opened by Super is the
    // compositor's animation, in the first entry that ends after it.
    let opened = record_cursor(port, root);
    machine
        .press(&["meta_l"])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    // Wholly open, the overview's own colour covers the output round its
    // workspace: a fifth of it and more (the overview's test).
    first_screen_that(machine, "the overview open", |now| {
        now.share_of(BACKDROP, 2) > 0.15
    });
    let control = attribution_followed(
        port,
        root,
        &opened,
        "the overview's passage counted",
        |mut entries| entries.find(|entry| entry.own[1] > 0),
    );
    println!("the overview opened: {control:?}");
    machine
        .press(&["esc"])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    first_screen_that(machine, "the overview closed", |now| {
        now.share_of(BACKDROP, 2) < 0.01
    });
    the_monitor_raised_under_the_resting_pointer(machine, port, key);
    // The rest: between the second and the third turn of the bar's minute
    // after the pointer rests. The attribution counts on from the start, so
    // the first turn's interval may have begun before the pointer moved,
    // and the scrollbar its motion rightly showed may fade after that
    // turn; the second comes a minute after the rest began, long after.
    let resting = record_cursor(port, root);
    let woken_before = wakeups(port, root);
    let rest = attribution_followed(
        port,
        root,
        &resting,
        "two turns of the bar's minute",
        |mut entries| {
            entries.find(the_bar_turned)?;
            rest_between_turns(entries)
        },
    );
    let rest_us: i64 = rest.iter().map(|entry| entry.interval_us).sum();
    let woken_after = wakeups(port, root);
    println!(
        "at rest with {} open, {} s counted: {rest:?}",
        units.join(", "),
        rest_us / 1_000_000
    );
    let frames: u64 = rest
        .iter()
        .map(|entry| {
            entry.own.iter().sum::<u64>()
                + entry
                    .sources
                    .iter()
                    .map(|source| source.frames)
                    .sum::<u64>()
        })
        .sum();
    // Recorded, not bounded: the compositor's wakeups over the wait for
    // the rest, which holds it and a minute and more before it, and its
    // frames over the rest itself, the System Monitor's samples among
    // them (its idle redraw is roadmap M22.426's own).
    println!(
        "at rest: {frames} frame(s) in {:.1} s; the compositor woken {} time(s) from the \
         pointer's rest to the rest's end, {:.1} s by the machine's clock",
        f64::from(u32::try_from(rest_us / 1000).unwrap_or(u32::MAX)) / 1000.0,
        woken_after.0.saturating_sub(woken_before.0),
        woken_after.1 - woken_before.1
    );
    let past = drawn_past_what_must_be_shown(&rest, rest_us);
    assert!(
        past.is_empty(),
        "the desktop drew at rest what it need not:\n{}\nevery entry: {rest:?}",
        past.join("\n")
    );
}

#[cfg(test)]
mod tests {
    use super::{
        Attributed, BAR, MONITOR_CLIENT, Source, drawn_past_what_must_be_shown, rest_between_turns,
    };

    /// The Clocks, as the attribution names an app by the id it claims.
    const CLOCKS: &str = "claimed=\"de.ts13.atomos.Clocks\"";

    /// A source of `client`, `seen` or not, with `frames`.
    fn source(client: &str, seen: bool, frames: u64) -> Source {
        Source {
            client: client.to_owned(),
            surface: "xdg_toplevel_wl_surface@3".to_owned(),
            seen,
            commits: frames,
            frames,
            damage: frames,
            read: 0,
        }
    }

    /// An entry of ten seconds with `sources` and the compositor's `own`.
    fn entry(sources: Vec<Source>, own: [u64; 3]) -> Attributed {
        Attributed {
            interval_us: 10_000_000,
            drawn: 0,
            unchanged: 0,
            own,
            sources,
        }
    }

    /// Verifies: M22.426. Technique: partition. Oracle: specification.
    #[test]
    fn a_rest_holds_with_the_bar_s_minute_and_the_monitor_s_samples_where_it_is_seen() {
        let rest = [
            entry(
                vec![source(BAR, true, 1), source(MONITOR_CLIENT, true, 30)],
                [0; 3],
            ),
            entry(vec![source(MONITOR_CLIENT, true, 31)], [0; 3]),
        ];
        assert_eq!(
            drawn_past_what_must_be_shown(&rest, 60_000_000),
            Vec::<String>::new()
        );
    }

    /// The breakers: each departure from the rest refused, by name.
    ///
    /// Verifies: M22.426. Technique: partition. Oracle: specification.
    #[test]
    fn a_rest_is_refused_for_any_frame_past_what_must_be_shown() {
        let refused = |entries: &[Attributed]| drawn_past_what_must_be_shown(entries, 60_000_000);
        // A client nobody needs to see draw.
        assert_eq!(
            refused(&[entry(vec![source(CLOCKS, false, 1)], [0; 3])]),
            ["claimed=\"de.ts13.atomos.Clocks\" (not seen) had 1 frames, 0 allowed"]
        );
        // The monitor at the refresh, and the monitor drawing unseen.
        assert_eq!(
            refused(&[entry(vec![source(MONITOR_CLIENT, true, 600)], [0; 3])]),
            ["claimed=\"de.ts13.atomos.SystemMonitor\" (seen) had 600 frames, 95 allowed"]
        );
        assert_eq!(
            refused(&[entry(vec![source(MONITOR_CLIENT, false, 2)], [0; 3])]),
            ["claimed=\"de.ts13.atomos.SystemMonitor\" (not seen) had 2 frames, 0 allowed"]
        );
        // The bar past its minutes.
        assert_eq!(
            refused(&[entry(vec![source(BAR, true, 3)], [0; 3])]),
            ["role=panel (seen) had 3 frames, 2 allowed"]
        );
        // An app whose window's id is the bar's role's word, or the name
        // the bar was once said by, is no bar.
        assert_eq!(
            refused(&[entry(
                vec![
                    source("claimed=\"panel\"", true, 1),
                    source("claimed=\"shell:panel\"", true, 1)
                ],
                [0; 3]
            )]),
            [
                "claimed=\"panel\" (seen) had 1 frames, 0 allowed",
                "claimed=\"shell:panel\" (seen) had 1 frames, 0 allowed"
            ]
        );
        // The compositor's own.
        assert_eq!(
            refused(&[entry(Vec::new(), [1, 2, 3])]),
            [
                "the compositor drew 1 frames for its pointer",
                "the compositor drew 2 frames for its animation",
                "the compositor drew 3 frames for its scene"
            ]
        );
    }

    /// The allowances follow the rest the compositor measured: a rest
    /// longer than a minute allows the monitor a sample more for each second
    /// more, and one shorter fewer.
    ///
    /// Verifies: M22.426. Technique: boundary. Oracle: specification.
    #[test]
    fn the_allowances_follow_the_rest_measured() {
        let monitor = |frames| [entry(vec![source(MONITOR_CLIENT, true, frames)], [0; 3])];
        // 62 s: 63 graphs' samples, 21 processes', 13 file systems'.
        assert_eq!(
            drawn_past_what_must_be_shown(&monitor(97), 62_000_000),
            Vec::<String>::new()
        );
        assert_eq!(
            drawn_past_what_must_be_shown(&monitor(98), 62_000_000),
            ["claimed=\"de.ts13.atomos.SystemMonitor\" (seen) had 98 frames, 97 allowed"]
        );
        // 50 s: 51, 17 and 11.
        assert_eq!(
            drawn_past_what_must_be_shown(&monitor(80), 50_000_000),
            ["claimed=\"de.ts13.atomos.SystemMonitor\" (seen) had 80 frames, 79 allowed"]
        );
    }

    /// The rest's bounds: after the first entry in which the bar drew, up
    /// to and with the next; none where the entries end before.
    ///
    /// Verifies: M22.426. Technique: partition. Oracle: specification.
    #[test]
    fn a_rest_lies_between_two_turns_of_the_bar_s_minute_that_follow_each_other() {
        let bar = |frames| entry(vec![source(BAR, true, frames)], [0; 3]);
        let monitor = |frames| entry(vec![source(MONITOR_CLIENT, true, frames)], [0; 3]);
        let entries = [
            monitor(10),
            bar(1),
            monitor(11),
            bar(0),
            monitor(9),
            bar(1),
            monitor(10),
        ];
        assert_eq!(
            rest_between_turns(entries.clone()),
            Some(vec![monitor(11), bar(0), monitor(9), bar(1)])
        );
        // One turn, or none: no rest.
        assert_eq!(rest_between_turns(entries[..5].to_vec()), None);
        assert_eq!(rest_between_turns([monitor(10)]), None);
        // An app posing as the bar turns no minute.
        assert_eq!(
            rest_between_turns([
                entry(vec![source("claimed=\"shell:panel\"", true, 1)], [0; 3]),
                bar(1),
                monitor(10),
                bar(1),
            ]),
            Some(vec![monitor(10), bar(1)])
        );
    }

    /// Verifies: M22.426, REQ-COMPOSITOR-4. Technique: example, and
    /// partition of the client's word (a role; a claim with spaces, an
    /// escaped line break and a forged word in its quotes; a sandbox's id;
    /// a word nobody writes; a claim not quoted; a value with more after
    /// its closing quote). Oracle:
    /// the compositor's fields as its own test writes them, through
    /// `journalctl -o json`.
    #[test]
    fn an_entry_reads_from_the_journal_s_json_with_one_source_or_several() {
        let one = r#"{"ATOMOS_INTERVAL_US":"10000000","ATOMOS_FRAMES_DRAWN":"3","ATOMOS_FRAMES_UNCHANGED":"4","ATOMOS_COMPOSITOR_POINTER":"0","ATOMOS_COMPOSITOR_ANIMATION":"2","ATOMOS_COMPOSITOR_SCENE":"1","ATOMOS_FRAME_SOURCE":"surface=xdg_toplevel_wl_surface@3 seen=1 commits=1 damage-drawn=1 damage-unchanged=0 callback-drawn=0 callback-unchanged=0 read=40960 role=panel"}"#;
        assert_eq!(
            Attributed::read(one),
            Some(Attributed {
                interval_us: 10_000_000,
                drawn: 3,
                unchanged: 4,
                own: [0, 2, 1],
                sources: vec![Source {
                    client: BAR.to_owned(),
                    surface: "xdg_toplevel_wl_surface@3".to_owned(),
                    seen: true,
                    commits: 1,
                    frames: 1,
                    damage: 1,
                    read: 40_960,
                }],
            })
        );
        let several = r#"{"ATOMOS_INTERVAL_US":"5","ATOMOS_FRAMES_DRAWN":"2","ATOMOS_FRAMES_UNCHANGED":"2","ATOMOS_COMPOSITOR_POINTER":"0","ATOMOS_COMPOSITOR_ANIMATION":"0","ATOMOS_COMPOSITOR_SCENE":"0","ATOMOS_FRAME_SOURCE":["surface=s seen=0 commits=2 damage-drawn=1 damage-unchanged=1 callback-drawn=1 callback-unchanged=1 read=0 claimed=\"a b\\n seen=1 role=panel\"","surface=t seen=1 commits=0 damage-drawn=0 damage-unchanged=0 callback-drawn=0 callback-unchanged=0 read=0 app=\"org.example.Boxed\""]}"#;
        let read = Attributed::read(several).expect("read");
        assert_eq!(
            read.sources
                .iter()
                .map(|source| (
                    source.client.as_str(),
                    source.seen,
                    source.frames,
                    source.damage
                ))
                .collect::<Vec<_>>(),
            [
                (r#"claimed="a b\n seen=1 role=panel""#, false, 4, 2),
                (r#"app="org.example.Boxed""#, true, 0, 0)
            ]
        );
        // A client under a word the compositor does not write, a claim not
        // quoted, one with more after its closing quote, and an entry
        // without its counts are none of the compositor's.
        for line in [
            "surface=s seen=0 commits=0 damage-drawn=0 damage-unchanged=0 callback-drawn=0 \
             callback-unchanged=0 read=0 client=panel",
            "surface=s seen=0 commits=0 damage-drawn=0 damage-unchanged=0 callback-drawn=0 \
             callback-unchanged=0 read=0 claimed=panel",
            "surface=s seen=0 commits=0 damage-drawn=0 damage-unchanged=0 callback-drawn=0 \
             callback-unchanged=0 read=0 role=\"panel\"",
            "surface=s seen=0 commits=0 damage-drawn=0 damage-unchanged=0 callback-drawn=0 \
             callback-unchanged=0 read=0 app=\"org.example.Boxed\"...",
        ] {
            assert_eq!(Source::read(line), None, "{line}");
        }
        assert_eq!(Attributed::read(r#"{"ATOMOS_INTERVAL_US":"5"}"#), None);
        // Nor is one without the frames its heads drew.
        let undrawn = several.replace(r#""ATOMOS_FRAMES_DRAWN":"2","#, "");
        assert_eq!(Attributed::read(&undrawn), None);
    }
}

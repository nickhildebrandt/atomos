// SPDX-License-Identifier: Apache-2.0

//! The Settings on a machine with a desktop session, as its person finds them
//! (roadmap M22.75, decision 0241): the machine's sound card, found by the
//! person's own PipeWire session and its session manager, is the output and the
//! input the Settings' Sound page shows -- read over PipeWire's `PulseAudio`
//! server by the Settings' own client -- and the screen is held to its
//! reference picture; and the page's own streams, which the session manager
//! links, run: its meter and its speaker test (decision 0241).

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::path::Path;
use std::time::{Duration, Instant};

use atomos_palette::BACKGROUND;
use atomos_testkit::qemu::{Machine, plain};
use atomos_testkit::timeout::Timeout;

use super::booted::tail;
use super::desktop::{SLACK, as_ada, every_app_stopped, kept_picture, look_at, settled};
use super::desktop_apps::{focused_by_the_person, opened};
use super::login::logged_in;
use super::pooled::as_root;

/// The Settings' application identifier: their name on the session bus,
/// which opens them.
const SETTINGS: &str = "de.ts13.atomos.SystemSettings";

/// The Settings' unit in the person's session.
fn settings_unit() -> String {
    atomos_app_id::app_unit(SETTINGS)
}

/// A launch of the Settings with `panel` on its command line, run in the
/// person's service manager and waited for, what it says handed back.
fn launched(panel: &str) -> String {
    format!("systemd-run --user --quiet --wait --collect --pipe atomos-system-settings {panel}")
}

/// What the session's policy names the machine's sound card, a PC's
/// chipset audio, as WirePlumber named it: the words every node of it
/// begins its description with.
const CARD: &str = "Built-in Audio";

/// The reference picture of the Sound page, from the crate.
const REFERENCE: &str = "tests/golden/desktop/atomos-system-settings-sound.ppm.gz";

/// What the Settings' journal says as the Sound page's own streams run
/// (`feeds::sound`): the output's meter opened, the server's reply read
/// whole.
const FOLLOWED: &str = "the output's level is followed";

/// What it says of the output's meter's first peak above silence.
const HEARD: &str = "the output's level rose above silence";

/// What it says of the speaker test's sound drained, its stream closed
/// then.
const PLAYED: &str = "the speaker test's sound played";

/// What it says of a stream of the page's that did not start, or of a
/// test's sound not said to have played.
const UNSTARTED: [&str; 3] = [
    "a sound device's level could not be followed",
    "the speaker test's sound could not be played",
    "the speaker test's sound was not said to have played",
];

/// The person's sound server lists the machine's card -- its nodes as the
/// session's policy made them, `pw-cli ls Node`, read back whole -- and the
/// Settings, opened by their name on the session bus and given the focus by
/// the person ([`focused_by_the_person`]), then asked for
/// their Sound page as a second launch asks them, show it: the screen,
/// once still, is held to the page's reference picture, the card's name
/// among what it shows. The Power page is asked for first, and is no
/// Sound page, so that the Sound page held to its picture is the one the
/// command line asked for, not the one the window opened at. Every app is
/// stopped before, as the steps before may leave them, and the Settings
/// after. Before they stop, the page's own streams run
/// ([`the_page_s_own_streams_run`]).
pub(crate) fn the_settings_show_the_sound_card(
    machine: &Machine,
    port: u16,
    (key, root): (&Path, &Path),
) {
    let before = every_app_stopped(machine, port, key);
    let deadline = Instant::now() + Timeout::Start.duration();
    let listed = loop {
        let (_, said) = logged_in(port, key, "pw-cli ls Node");
        if said.contains(CARD) {
            break said;
        }
        assert!(
            Instant::now() < deadline,
            "the person's sound server lists no card of the machine's:\n{said}\n{}",
            tail(&plain(&machine.said()))
        );
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): the person's sound server listing the machine's card, asked over ssh every second; the event it should wait on instead: PipeWire's own word of the change, `pw-mon` over one ssh session, each event read as it comes"
        )]
        std::thread::sleep(Duration::from_secs(1));
    };
    println!("the person's sound server:\n{listed}");
    let started = guest_now(port, key);
    // Opened by their name on the session bus.
    opened(port, key, &[SETTINGS]);
    let deadline = Instant::now() + Timeout::Boot.duration();
    loop {
        let shown = settled(machine, "the Settings");
        if shown != before && shown.share_of(BACKGROUND, 2) < 0.95 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "the Settings drew no window\n{}",
            tail(&plain(&machine.said()))
        );
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): the Settings' window drawn, the screen settled again every second until it is not the background; the event it should wait on instead: the display's updates as QEMU sends them -- the framebuffer updates a VNC client of the machine's display is told -- each picture checked as it comes"
        )]
        std::thread::sleep(Duration::from_secs(1));
    }
    // Shown without the focus, as a window an app shows of its own: the
    // person gives it, and the page is held to its picture as she sees it.
    focused_by_the_person(machine, port, key, SETTINGS);
    // A second launch hands its command line to the Settings running, which
    // show the panel it names, as the shell's quick settings open one: in
    // the person's service manager, whose environment names the kit's
    // schemas (`GSETTINGS_SCHEMA_DIR`), which every launch opens before it
    // hands its command line on (the kit's `program::application`). A login
    // by ssh has no such environment, and a launch from it says the schema
    // is not installed.
    let reference = Path::new(env!("CARGO_MANIFEST_DIR")).join(REFERENCE);
    as_ada(
        port,
        key,
        &launched("power"),
        "the Settings could not be asked for their Power page",
    );
    let power = settled(machine, "the Power page");
    as_ada(
        port,
        key,
        &launched("sound"),
        "the Settings could not be asked for their Sound page",
    );
    let shown = settled(machine, "the Sound page");
    let unlike = power.differing(&shown, SLACK);
    println!("the Power page: {unlike:?} pixel(s) differ from the Sound page");
    assert_ne!(
        unlike,
        Some(0),
        "asked for their Power page, the Settings showed the Sound page: the second \
         launch's command line was not handed over"
    );
    let kept = kept_picture("sound", &shown);
    let held =
        atomos_testkit::screen::held_to(&super::desktop::timeless(&shown), &reference, SLACK)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    println!("the Sound page: {held}");
    assert!(
        held.holds(),
        "the Sound page is drawn other than {}: {held}; {}",
        reference.display(),
        look_at(&kept)
    );
    the_page_s_own_streams_run(machine, port, (key, root), &started);
    as_ada(
        port,
        key,
        &format!("systemctl --user stop '{}'", settings_unit()),
        "the Settings could not be stopped",
    );
}

/// The guest's clock now, in seconds since the epoch to the microsecond,
/// as `journalctl --since=@` reads it.
fn guest_now(port: u16, key: &Path) -> String {
    as_ada(
        port,
        key,
        "date +%s.%6N",
        "the machine's clock could not be read",
    )
    .trim()
    .to_owned()
}

/// The Sound page's own streams against the person's PipeWire, whose
/// session manager links them (decision 0241; the review of block
/// soundpage2, its ruling 2): the output's meter opened, the server's
/// reply read whole; the speaker test opened by its button's mnemonic,
/// Alt+T, and its first speaker -- which has the focus -- played by Space:
/// its sound drained, and the output's meter, which reads the sink's
/// monitor, carrying a peak above silence as it played; no stream of the
/// page's said not to start. The Settings' lines are read by `root`, as
/// the person's units write to the system's journal: each one waited for
/// is followed there since the guest's clock said `since` -- the meter's
/// since the Settings started, the test's since Space was pressed -- over
/// one ssh session, until the Settings say something after it or an
/// answer's time has passed.
fn the_page_s_own_streams_run(
    machine: &Machine,
    port: u16,
    (key, root): (&Path, &Path),
    since: &str,
) {
    let journal = |since: &str| {
        format!(
            "journalctl -b -q --no-pager -o cat --since=@{since} _UID=$(id -u ada) \
             '_SYSTEMD_USER_UNIT={}'",
            settings_unit()
        )
    };
    let waited = |line: &str, since: &str, what: &str| {
        let said = as_root(
            port,
            root,
            &format!(
                "timeout {} {} --follow 2>/dev/null | grep -m1 -F {line:?} || true",
                Timeout::Answer.duration().as_secs(),
                journal(since)
            ),
        );
        assert!(
            said.contains(line),
            "{what}: the Settings did not say {line:?}:\n{}\n{}",
            as_root(port, root, &journal(since)),
            tail(&plain(&machine.said()))
        );
    };
    waited(FOLLOWED, since, "the output's meter");
    machine
        .press_together(&["alt", "t"])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let _ = settled(machine, "the speaker test's dialog");
    let pressed = guest_now(port, key);
    machine
        .press(&["spc"])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    waited(PLAYED, &pressed, "the speaker test");
    machine
        .press(&["esc"])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let played = as_root(port, root, &journal(&pressed));
    println!("the Settings' journal since the test was played:\n{played}");
    assert!(
        played.contains(HEARD),
        "the output's meter carried no peak above silence as the test played:\n{played}"
    );
    let said = as_root(port, root, &journal(since));
    println!("the Settings' journal:\n{said}");
    for line in UNSTARTED {
        assert!(
            !said.contains(line),
            "a stream of the Sound page's did not start: {line:?}\n{said}"
        );
    }
}

// SPDX-License-Identifier: Apache-2.0

//! A desktop machine as its person finds it (roadmap M12.1): started under
//! Secure Boot straight into the person's session, the compositor serving
//! on the machine's screen -- how long after the kernel's start said, and
//! measured apart on a quiet machine (measurement 0208) -- and every app of
//! the kit drawing its window there, each held, alone on the screen, to a
//! reference picture of the screen.

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use atomos_palette::{BACKDROP, BACKGROUND};
use atomos_qemu::machine;
use atomos_testkit::qemu::{Machine, asked, booted_from, card, described, plain};
use atomos_testkit::screen::Picture;
use atomos_testkit::timeout::Timeout;
use atomos_testkit::wire;
use atomos_wayland::{clients, quota};

use super::alarms::CALL;
use super::booted::tail;
use super::building::{
    built_with_its_desktop, enrolled_firmware, its_raw_disk, signing_keys, started_from,
};
use super::desktop_memory::readout;
use super::kept::with_ssh_forwarded;
use super::login::{BOUNDED_CONFIGURATION, EXAMPLE_KEY, logged_in, logged_in_as};
use super::memory_budgets;
use super::vm::{changed_in_its_project, looked_up_by_nobody};
use crate::common::fixtures::edited;

/// How far a channel of a pixel may be from the reference's and the pixel
/// still be the same: Mesa's software rasteriser rounds its antialiasing by
/// the processor's vector unit, which differs between the VMs the test runs
/// on; nothing a person sees differs by this much.
pub(crate) const SLACK: u8 = 8;

/// The machine: the bounded fixture -- `ada` a person with a key the test
/// makes, logged in to over SSH -- with a desktop session for her, and
/// `socat`, which joins a hostile client the test speaks to the session's
/// compositor ([`hostile_clients_end_alone`]), built and started in `at`.
/// Answers the machine, booted, the port its SSH is forwarded to, and the
/// key.
pub(crate) fn a_desktop_machine(at: &Path) -> (Machine, u16, PathBuf) {
    a_desktop_machine_showing(at, machine::Display::Vga)
}

/// The machine was handed nothing of the test's environment: QEMU's own,
/// as the kernel keeps it for its process, is exactly what
/// [`atomos_testkit::run::cleared`] writes -- both D-Bus buses closed --
/// so that no variable of the run, `ATOMOS_BLESS` among them, reaches the
/// machine or what it draws.
pub(crate) fn the_machine_has_nothing_of_the_test_s_environment(machine: &Machine) {
    use atomos_testkit::bus::{CLOSED, SESSION_BUS, SYSTEM_BUS};
    let file = format!("/proc/{}/environ", machine.pid());
    let environment = std::fs::read(&file)
        .unwrap_or_else(|error| panic!("{file}: {}", atomos_error::said(&error)));
    let mut variables: Vec<String> = environment
        .split(|byte| *byte == 0)
        .filter(|variable| !variable.is_empty())
        .map(|variable| String::from_utf8_lossy(variable).into_owned())
        .collect();
    variables.sort();
    assert_eq!(
        variables,
        vec![
            format!("{SESSION_BUS}={CLOSED}"),
            format!("{SYSTEM_BUS}={CLOSED}")
        ],
        "QEMU was handed the test's variables"
    );
}

/// [`a_desktop_machine`], its screen on `display`.
pub(crate) fn a_desktop_machine_showing(
    at: &Path,
    display: machine::Display,
) -> (Machine, u16, PathBuf) {
    let key = a_desktop_built(at);
    let (machine, port) = a_desktop_started_showing(at, at, display);
    (machine, port, key)
}

/// The machine of [`a_desktop_machine`] built in `at` and not started: its
/// disk there, the one every start of it begins from, its first boot to
/// come. Answers the key `ada` is logged in with.
pub(crate) fn a_desktop_built(at: &Path) -> PathBuf {
    let key = at.join("key");
    let made = atomos_testkit::run::command("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-C", "desktop@test", "-f"])
        .arg(&key)
        .status()
        .expect("ssh-keygen runs; the effect stage checks that it is installed");
    assert!(made.success(), "no key was made");
    let public = std::fs::read_to_string(at.join("key.pub")).expect("its public half");
    let configuration = changed_in_its_project(at, BOUNDED_CONFIGURATION, |fixture| {
        format!(
            "{}\ndesktop:\n  users: [ada]\npackages: [socat]\n",
            edited(&fixture, EXAMPLE_KEY, public.trim())
        )
    });
    looked_up_by_nobody(at);
    signing_keys(&at.join("keys"));
    built_with_its_desktop(at, &configuration.display().to_string());
    its_raw_disk(at);
    key
}

/// The machine built in `at` ([`a_desktop_built`]) started from the disk in
/// `workspace` -- `at` itself, or another directory given a copy of the
/// disk not yet started from -- with its TPM and its sockets there too: a
/// workspace is one machine, started the first time where its TPM is not
/// yet there, and again where it is, its disk and TPM as the start before
/// left them and its firmware's variables made anew, as at every start of
/// a test's machine. Answers the machine, booted, and the port its SSH is
/// forwarded to.
pub(crate) fn a_desktop_started(at: &Path, workspace: &Path) -> (Machine, u16) {
    a_desktop_started_showing(at, workspace, machine::Display::Vga)
}

/// [`a_desktop_started`], its screen on `display`.
fn a_desktop_started_showing(
    at: &Path,
    workspace: &Path,
    display: machine::Display,
) -> (Machine, u16) {
    with_ssh_forwarded(|network| {
        Machine::start(
            &enrolled_firmware(&at.join("keys"), workspace),
            workspace,
            &machine::Machine {
                disks: vec![booted_from(&started_from(workspace))],
                ports: vec![asked(workspace)],
                display,
                ..its_hardware(workspace, network)
            },
        )
    })
}

/// The machine's hardware, with no disk yet, its one card plugged into
/// `network`: memory and processors for the software rasteriser, a screen
/// for the compositor to serve on, a sound card for the person's sound
/// server to find, and the card in the slot the bounded fixture binds its
/// `lan` to (`pci-0000:00:10.0`) -- the same for every boot of it, the one
/// broken again too, so that what it claims of its screen, its sound and
/// its network is there.
pub(crate) fn its_hardware(at: &Path, network: machine::Network) -> machine::Machine {
    machine::Machine {
        memory: machine::mebibytes(3072),
        processors: std::num::NonZeroU32::new(2).expect("two"),
        cards: vec![card("52:54:00:00:04:03", Some(0x10), network)],
        display: machine::Display::for_screen(true),
        sound: machine::Sound::Hda,
        ..described(at)
    }
}

/// How long the screen stays the same once it is still: four seconds, past
/// the end of what an app animates as its window appears and past the focus
/// outline a key press makes GTK show, which it hides three seconds after
/// the last key (`gtk_window_set_focus_visible`; measured, the Clocks'
/// "Add Alarm..." outlined from 0.6 to 3.8 seconds after `Alt+2`).
const STILL_FOR: Duration = Duration::from_secs(4);

/// How often the screen is looked at while it settles, from the start of
/// one picture to the next's -- or as often as QEMU's `screendump` allows,
/// where one takes longer (60 ms idle): a state that lasts longer than that
/// is seen. A picture a second missed one: GTK's caret blinks with a period
/// of 1.2 seconds, and on a loaded machine a second's pause and a
/// `screendump` came to that period, so that four pictures in a row fell on
/// its hidden phase and the Calculator was held to its reference without
/// its caret (50 pixels, its 2 by 25; the Text Editor's 1 by 17). A picture
/// each 200 ms sees the caret's shorter phase, 0.4 seconds, twice.
const LOOKED_AT_EVERY: Duration = Duration::from_millis(200);

/// The screen once it is still: every picture taken for [`STILL_FOR`], one
/// each [`LOOKED_AT_EVERY`], the same.
pub(crate) fn settled(machine: &Machine, what: &str) -> Picture {
    let deadline = Instant::now() + Timeout::Boot.duration();
    let mut still: Option<(Picture, Instant)> = None;
    loop {
        let looked = Instant::now();
        let now = machine
            .screen()
            .unwrap_or_else(|error| panic!("{what}: {}", atomos_error::said(&error)));
        let taken = Instant::now();
        match &still {
            Some((before, since)) if before.differing(&now, 0) == Some(0) => {
                if taken.duration_since(*since) >= STILL_FOR {
                    return now;
                }
            }
            _ => still = Some((now, taken)),
        }
        assert!(
            taken < deadline,
            "{what}: the screen did not settle\n{}",
            tail(&plain(&machine.said()))
        );
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): the screen still, pictures 200 ms apart the same for four seconds; the event it should wait on instead: the display's updates as QEMU sends them -- the framebuffer updates a VNC client of the machine's display is told -- each picture checked as it comes"
        )]
        std::thread::sleep(LOOKED_AT_EVERY.saturating_sub(looked.elapsed()));
    }
}

/// The first screen that `shows` holds of, one looked at each
/// [`LOOKED_AT_EVERY`]: for a screen that means something before it is
/// still -- an app's window drawn -- and may never be still, as a graph
/// redrawn each second is not. Waited for within [`Timeout::Boot`], a
/// liveness bound.
pub(crate) fn first_screen_that(
    machine: &Machine,
    what: &str,
    shows: impl Fn(&Picture) -> bool,
) -> Picture {
    let deadline = Instant::now() + Timeout::Boot.duration();
    loop {
        let looked = Instant::now();
        let now = machine
            .screen()
            .unwrap_or_else(|error| panic!("{what}: {}", atomos_error::said(&error)));
        if shows(&now) {
            return now;
        }
        assert!(
            Instant::now() < deadline,
            "{what}: never shown; the screen is mostly {:?}\n{}",
            now.commonest(),
            tail(&plain(&machine.said()))
        );
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): the screen read every 200 ms until it shows what is asked; the event it should wait on instead: the display's updates as QEMU sends them -- the framebuffer updates a VNC client of the machine's display is told -- each picture checked as it comes"
        )]
        std::thread::sleep(LOOKED_AT_EVERY.saturating_sub(looked.elapsed()));
    }
}

/// The part of a picture that shows a measure of the machine, which no
/// reference holds: its left, top, right and bottom edge, in the screen's
/// pixels, painted black in the picture and in its reference alike. The
/// System Monitor's file systems show their sizes, what is free and what is
/// used, with its bar, and these follow what the image holds -- the EFI
/// partition's use changes with every kernel -- so its columns Total,
/// Available and Used are left out, and the rest of the window is held.
const MEASURED: &[(&str, [usize; 4])] = &[("atomos-system-monitor", [750, 114, 1040, 160])];

/// What the compositor says once it serves, on the machine's screen.
pub(crate) const SERVING: &str = "serving wayland-1 on Virtual-1, 1280x800";

/// What the compositor says of DMA-BUF buffers before it serves.
const DMABUF_SERVED: &str = "DMA-BUF buffers are";

/// The compositor's line of DMA-BUF buffers, as the console shows it: what
/// it serves clients' buffers of, and on which device.
pub(crate) fn dmabuf_line(said: &str) -> String {
    let line = said
        .lines()
        .find_map(|line| line.split_once(DMABUF_SERVED))
        .map_or_else(
            || {
                panic!(
                    "the compositor said nothing of DMA-BUF buffers\n{}",
                    tail(said)
                )
            },
            |(_, rest)| format!("{DMABUF_SERVED}{rest}"),
        );
    println!("the compositor said: {line}");
    line
}

/// What the compositor says at the first frame shown on the machine's
/// screen where it reads the fences of the frames' buffers (roadmap
/// M22.241): the time a frame's drawing ended, which its frame clock counts.
const TIMED_BY_FENCES: &str = "the frames of Virtual-1 are timed by the fences of their buffers";

/// Holds that the compositor said its frames on the machine's screen are
/// timed by the fences of their buffers, as the console `said` shows: each
/// frame's buffer handed over its writers' fences at its commit, and its
/// flip read when they signalled -- on bochs-drm, whose buffers the
/// processor draws, the kernel's stub fence, signalled before the commit.
pub(crate) fn timed_by_fences(said: &str) {
    let line = said
        .lines()
        .find(|line| line.contains(TIMED_BY_FENCES))
        .unwrap_or_else(|| {
            panic!(
                "the compositor did not say its frames are timed by their buffers' fences\n{}",
                tail(said)
            )
        });
    println!("{line}");
}

/// Waits until the compositor says it serves on the machine's screen, and
/// answers when it said so, by the kernel's clock: the time from the
/// kernel's start to the desktop's, as the journal stamps the line on the
/// console. That time is what a person waits, measured on a quiet machine
/// reserved for it (measurement 0208), never held to a bound on a machine
/// the test shares (CONTRIBUTING.md §5d rule 45): the wait ends only a boot
/// that hangs, at its liveness bound, `Timeout::Boot`, saying the guest's
/// whole journal as its console carried it.
pub(crate) fn served(machine: &Machine) -> Duration {
    atomos_testkit::timed::reached(|| machine.said(), SERVING, Timeout::Boot).unwrap_or_else(
        |unreached| {
            panic!(
                "the compositor never served on the screen: {}",
                atomos_error::said(&*unreached)
            )
        },
    )
}

/// What a measurement's `times` say, each by the nearest rank: how many,
/// the least, the median and the 90th percentile -- each with its
/// distribution-free interval at 95 % confidence, a side the sample is too
/// small for said as `-` (`atomos_frametrace::statistics`, the order
/// statistics every measure of the desktop is said in) -- and the most.
pub(crate) fn spread(times: &[Duration]) -> String {
    use atomos_frametrace::statistics::{interval, quantile};
    let micros: Vec<i64> = times
        .iter()
        .map(|took| i64::try_from(took.as_micros()).expect("a boot's time in microseconds"))
        .collect();
    let seconds = |value: Option<i64>| {
        value
            .and_then(|micros| u64::try_from(micros).ok())
            .map_or_else(
                || "-".to_owned(),
                |micros| format!("{:.2} s", Duration::from_micros(micros).as_secs_f64()),
            )
    };
    let estimated = |per_mille| {
        interval(&micros, per_mille, 950).map_or_else(
            || "-".to_owned(),
            |estimate| {
                format!(
                    "{} (95 % between {} and {})",
                    seconds(Some(estimate.point)),
                    seconds(estimate.lower),
                    seconds(estimate.upper)
                )
            },
        )
    };
    format!(
        "{} boots: least {}, median {}, 90th percentile {}, most {}",
        times.len(),
        seconds(quantile(&micros, 0)),
        estimated(500),
        estimated(900),
        seconds(quantile(&micros, 1000))
    )
}

/// Waits, once the compositor serves -- `served`, by the kernel's clock
/// ([`served`]) -- until the first app's window is on the screen, and
/// answers how long after power-on, `powered_on`, that was: the
/// compositor's background shown -- so the compositor draws, and the
/// firmware's and the kernel's consoles are gone -- and something other
/// than it over a twentieth of the screen at least, an app's window, as the
/// session starts every app of the kit once the compositor serves. Read
/// from the screen every quarter of a second, and only from then, so that
/// no picture taken slows the start the time it served by measures; as the
/// kiosk's program's first frame is read from its journal line. The
/// comparison of the two images' power-on times in the kiosk module's page.
///
/// The wait is a liveness bound, a boot's category of patience (§5d rule
/// 35) and never a bound on how long the boot took, which is measured
/// apart (rule 45): the kernel's time at the compositor's line and the
/// host's since, past which a boot that hangs fails with its slowest
/// stretch and the load it met.
pub(crate) fn first_app_frame(
    machine: &Machine,
    powered_on: Instant,
    served: Duration,
) -> Duration {
    let since = Instant::now();
    loop {
        let picture = machine
            .screen()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let background = picture.share_of(BACKGROUND, 2);
        if (0.05..0.95).contains(&background) {
            return powered_on.elapsed();
        }
        let waited = served.saturating_add(since.elapsed());
        let patience = Timeout::Boot.duration();
        if waited >= patience {
            let stretch = atomos_testkit::timed::slowest(&plain(&machine.said()), waited)
                .map_or_else(
                    || "no two lines of its console stamped by then".to_owned(),
                    |stretch| stretch.to_string(),
                );
            panic!(
                "no app's window was shown {waited:?} after the kernel started, past a \
                 boot's patience of {patience:?}, the screen mostly {:?}\n\
                 its slowest stretch by then: {stretch}\n\
                 the load it met: {}",
                picture.commonest(),
                atomos_testkit::contention::Contention::now()
            );
        }
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): the screen read every 250 ms until the app's first frame; the event it should wait on instead: the compositor's line of the app's first frame, watched on the serial console as said_times waits"
        )]
        std::thread::sleep(Duration::from_millis(250));
    }
}

/// What the compositor says when it reads the firmware's logo for its
/// handover frame (decision 0269), before the place it was drawn at.
const LOGO_READ: &str = "the firmware's logo, ";

/// What the compositor says once a client drew and it reveals the session
/// through the handover frame.
const REVEALED: &str = "a client's surface is drawn: the screen is revealed";

/// What it says where it starts no client of its own -- no shell, as the
/// image's session has none until the shell is wired (M22.166) -- and so
/// reveals the session from its first frame.
const REVEALED_AT_ONCE: &str =
    "no client of the compositor's own to wait for: the screen is revealed from its first frame";

/// What it says where its own client drew nothing within the handover
/// frame's deadline: the screen held covered for 3 s, which no start of a
/// machine may take (the brief: no time is wasted).
const REVEALED_AT_THE_DEADLINE: &str = "no client drew within 3000 ms of the first frame";

/// What the compositor says once the reveal ended, before how long it
/// took and in how many frames: "... over 200 ms in 13 frames".
pub(crate) const PASSAGE: &str = "the content was revealed over ";

/// Whether `said` holds the compositor's word that it reveals the session:
/// its client drew, or it awaits none -- or its client never drew, which
/// [`handed_over_from_the_firmware`] refuses.
fn says_revealed(said: &str) -> bool {
    [REVEALED, REVEALED_AT_ONCE, REVEALED_AT_THE_DEADLINE]
        .iter()
        .any(|marker| said.contains(marker))
}

/// What the kernel says where its framebuffer console takes the screen:
/// the text console that wipes the firmware's logo (measurement 0187).
const CONSOLE_TAKEN: &str = "Console: switching to colour frame buffer device";

/// How long the screen is watched after the compositor said it reveals
/// the session: the reveal's 200 ms and a margin for a loaded VM.
const AFTER_THE_REVEAL: Duration = Duration::from_secs(3);

/// The side of the square cells a picture is compared in, in pixels: what
/// changed is kept by cell, so that the logo's own place is judged once
/// the compositor has said where it is, and the firmware's own text in a
/// corner (OVMF's boot manager writes a line on the screen) is not taken
/// for the logo changing.
const CELL: usize = 32;

/// The longest the screen may be black at the compositor's mode set, on
/// QEMU's standard VGA alone: `bochs-drm` sets a mode by enabling the
/// display anew, which QEMU answers by clearing the first screen of video
/// memory (`hw/display/vga.c`, without `VBE_DISPI_NOCLEARMEM`), the frame
/// that set the mode with it where it lies there; the compositor draws it
/// again at once (`kms/mod.rs`), and the screen is black until that frame's
/// flip. Measured from the first black picture to the next that is not:
/// two frames of the software rasteriser on the reference VM, which drew
/// three in 621 ms (measurement 0187). A GPU that keeps a buffer through a
/// mode set shows none: [`black_allowed`].
const BLACK_AT_THE_MODE_SET: Duration = Duration::from_millis(600);

/// How long the screen may be black at the compositor's mode set on
/// `display`: [`BLACK_AT_THE_MODE_SET`] on QEMU's standard VGA, which
/// clears its video memory there; nothing on a virtio GPU, which scans out
/// the buffer the compositor drew and clears none.
fn black_allowed(display: machine::Display) -> Duration {
    if display == machine::Display::Vga {
        BLACK_AT_THE_MODE_SET
    } else {
        Duration::ZERO
    }
}

/// One picture after the firmware's logo, as it is judged: when it was
/// taken, what the compositor had said once it was, whether it was black,
/// how many pixels of each cell differ from the logo's picture, and how
/// much of it lies between black and the background.
#[derive(Debug)]
pub(crate) struct Taken {
    /// When, after the machine started.
    pub(crate) at: Duration,
    /// Whether the compositor had said it serves, read after the picture
    /// was taken.
    pub(crate) serving: bool,
    /// Whether it had said it reveals the session, read after the picture
    /// was taken: a picture before is the handover frame or the firmware's.
    pub(crate) revealed: bool,
    /// The kernel's time of the machine's last line read after it: where
    /// it lies among what the machine said.
    pub(crate) kernel: Option<Duration>,
    /// Whether every pixel was black.
    pub(crate) black: bool,
    /// The pixels that differ from the logo's picture, cell by cell, row
    /// by row; none where the sizes differ.
    pub(crate) cells: Option<Vec<u32>>,
    /// The share of its pixels darker than the background and not black:
    /// the background as the handover frame covers part of it. Measured
    /// once the compositor said it reveals, 0 before.
    pub(crate) between: f64,
}

/// What the screen showed from power-on until after the compositor revealed
/// the session, judged picture by picture as it was taken -- a picture of
/// 1280x800 is 3 MB, and the screen is read as often as QEMU answers.
#[derive(Debug)]
pub(crate) struct FromPowerOn {
    /// The first picture with the firmware's logo: the first not black of
    /// the machine's own screen size, after QEMU's own placeholder.
    pub(crate) logo: Picture,
    /// When it was taken, after the machine started.
    pub(crate) logo_at: Duration,
    /// Every picture after it.
    pub(crate) taken: Vec<Taken>,
    /// The last picture.
    pub(crate) last: Picture,
    /// What the machine said meanwhile.
    pub(crate) said: String,
}

/// The pixels of `picture` that differ from `first`'s, by [`CELL`].
fn differing_cells(first: &Picture, picture: &Picture) -> Option<Vec<u32>> {
    if (first.width, first.height) != (picture.width, picture.height) {
        return None;
    }
    let across = first.width.div_ceil(CELL);
    let mut cells = vec![0_u32; across * first.height.div_ceil(CELL)];
    for (index, (one, two)) in first.pixels.iter().zip(&picture.pixels).enumerate() {
        if one != two {
            let (x, y) = (index % first.width, index / first.width);
            cells[(y / CELL) * across + x / CELL] += 1;
        }
    }
    Some(cells)
}

/// The share of `picture`'s pixels between black and [`BACKGROUND`]: no
/// channel brighter than the background's, and neither black nor the
/// background itself -- the background under the handover frame's black,
/// part covered.
fn between_black_and_the_background(picture: &Picture) -> f64 {
    if picture.pixels.is_empty() {
        return 0.0;
    }
    let between = picture
        .pixels
        .iter()
        .filter(|pixel| {
            **pixel != [0, 0, 0]
                && **pixel != BACKGROUND
                && pixel.iter().zip(BACKGROUND).all(|(one, most)| *one <= most)
        })
        .count();
    #[expect(
        clippy::cast_precision_loss,
        reason = "a count of a screen's pixels, far below 2^52"
    )]
    let share = between as f64 / picture.pixels.len() as f64;
    share
}

/// The pictures of `taken`, a line each: when, black, the logo's own
/// picture or another, and what the compositor had said by then.
fn timeline(taken: &[Taken]) -> String {
    taken
        .iter()
        .map(|taken| {
            let changed = taken.cells.as_ref().map_or(usize::MAX, |cells| {
                cells.iter().filter(|cell| **cell > 0).count()
            });
            format!(
                "{:>9.3} s (kernel {:>9.3} s) {} {:>4} cells changed, {:.3} between{}{}",
                taken.at.as_secs_f64(),
                taken.kernel.unwrap_or_default().as_secs_f64(),
                if taken.black { "black" } else { "     " },
                changed,
                taken.between,
                if taken.serving { ", serving" } else { "" },
                if taken.revealed { ", revealed" } else { "" },
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// The lines of `said` of the compositor, its shell and the session, for
/// a failure's reader.
fn the_session_s_lines(said: &str) -> String {
    said.lines()
        .filter(|line| {
            [
                "compositor",
                "atomos-shell",
                "session",
                LOGO_READ,
                "handover",
            ]
            .iter()
            .any(|marker| line.contains(marker))
        })
        .map(str::trim)
        .collect::<Vec<_>>()
        .join("\n")
}

/// Watches the screen of `machine`, started at `started`, from power-on
/// until [`AFTER_THE_REVEAL`] after the compositor said it reveals the
/// session. Each picture that differs in kind from the one before -- black
/// or not, how many cells differ, revealed or not -- is kept in `at`, the
/// test's directory, named by its time, for a failure's reader.
pub(crate) fn from_power_on(machine: &Machine, started: Instant, at: &Path) -> FromPowerOn {
    let deadline = started + Timeout::Boot.duration();
    let mut logo: Option<(Picture, Duration)> = None;
    let mut taken = Vec::new();
    let mut revealed: Option<Instant> = None;
    loop {
        let picture = machine
            .screen()
            .unwrap_or_else(|error| panic!("the screen: {}", atomos_error::said(&error)));
        let when = started.elapsed();
        // What was said is read after the picture: a line said while it was
        // taken counts for it. A line can still come later than the frame
        // it announces ([`the_logo_held_until_the_reveal`]).
        let said = plain(&machine.said());
        let black = picture.share_of([0, 0, 0], 0) >= 1.0;
        let revealing = says_revealed(&said);
        match &logo {
            None if !black && picture.width > 640 => logo = Some((picture.clone(), when)),
            None => {}
            Some((first, _)) => {
                let this = Taken {
                    at: when,
                    serving: said.contains(SERVING),
                    revealed: revealing,
                    kernel: said
                        .lines()
                        .rev()
                        .find_map(atomos_testkit::timed::kernel_time),
                    black,
                    cells: differing_cells(first, &picture),
                    between: if revealing {
                        between_black_and_the_background(&picture)
                    } else {
                        0.0
                    },
                };
                let kind = |taken: &Taken| {
                    (
                        taken.black,
                        taken.revealed,
                        taken
                            .cells
                            .as_ref()
                            .map(|cells| cells.iter().filter(|cell| **cell > 0).count()),
                    )
                };
                if taken.last().is_none_or(|last| kind(last) != kind(&this)) {
                    let _kept = std::fs::copy(
                        at.join("screen.ppm"),
                        at.join(format!("picture-{:09.3}.ppm", when.as_secs_f64())),
                    );
                }
                taken.push(this);
            }
        }
        if revealed.is_none() && revealing {
            revealed = Some(Instant::now());
        }
        if revealed.is_some_and(|when| when.elapsed() >= AFTER_THE_REVEAL) {
            let (logo, logo_at) = logo.unwrap_or_else(|| {
                panic!(
                    "the firmware's logo was never on the screen\n{}",
                    tail(&said)
                )
            });
            return FromPowerOn {
                logo,
                logo_at,
                taken,
                last: picture,
                said,
            };
        }
        assert!(
            Instant::now() < deadline,
            "the compositor never revealed the session\n{}\n{}\n{}",
            timeline(&taken),
            the_session_s_lines(&said),
            tail(&said)
        );
    }
}

/// The logo's place as the compositor said it read it: its size and its
/// top left corner, `193x58 at 543,371`.
fn logo_place(line: &str) -> Option<(usize, usize, usize, usize)> {
    let rest = line.split_once(LOGO_READ)?.1;
    let (size, rest) = rest.split_once(" at ")?;
    let (width, height) = size.split_once('x')?;
    let corner = rest.split(',').take(2).collect::<Vec<_>>();
    let number = |text: &str| {
        text.trim_matches(|c: char| !c.is_ascii_digit())
            .parse::<usize>()
            .ok()
    };
    Some((
        number(width)?,
        number(height)?,
        number(corner.first()?)?,
        number(corner.get(1)?)?,
    ))
}

/// The kernel's time of the first line of `said` holding `marker`.
pub(crate) fn said_at(said: &str, marker: &str) -> Option<Duration> {
    said.lines()
        .find(|line| line.contains(marker))
        .and_then(atomos_testkit::timed::kernel_time)
}

/// The pictures that were black where the compositor set the mode, for no
/// longer than `allowed` ([`black_allowed`]): the first black ones in a row after it
/// said it serves, where the next picture came within the bound of the
/// first -- a reveal from the first frame is under way by then, and no
/// frame of it is black. Any other black picture is a black
/// frame.
fn black_at_the_mode_set(taken: &[Taken], allowed: Duration) -> Vec<Duration> {
    let Some(first) = taken.iter().position(|taken| taken.serving && taken.black) else {
        return Vec::new();
    };
    let end = taken[first..]
        .iter()
        .position(|taken| !taken.black)
        .map_or(taken.len(), |after| first + after);
    let ended = taken.get(end).map_or(Duration::MAX, |taken| taken.at);
    if allowed.is_zero() || ended.saturating_sub(taken[first].at) > allowed {
        return Vec::new();
    }
    taken[first..end].iter().map(|taken| taken.at).collect()
}

/// That the cells the logo covers, where `logo_line` says the compositor
/// read it, changed by no pixel until the compositor revealed the session:
/// the firmware's picture, and the compositor's first frames after it,
/// drew the same logo in the same place.
///
/// A reveal is a fade of the handover frame away from the session, which
/// never comes back to the untouched logo: a picture with the logo changed
/// that a picture with the logo untouched follows is a change before the
/// reveal, whatever the serial line had said by then. The serial line is
/// no clock for the screen: the journal reads the compositor's lines when
/// it gets to them, and passes them on to the console in batches, half a
/// second and more after the compositor wrote them -- after the frames
/// they announce were on the screen (2026-12-23, `virtio-vga`: the line of
/// a reveal from the first frame stamped 41 ms before the line of its end,
/// said 531 ms later). Where the compositor waits for a client of its own,
/// whose word reveals the session, a picture with the logo changed before
/// that word was read is a change before the reveal as well.
fn the_logo_held_until_the_reveal(watched: &FromPowerOn, logo_line: &str, allowed: Duration) {
    let said = &watched.said;
    let (width, height, x, y) =
        logo_place(logo_line).unwrap_or_else(|| panic!("no place in {logo_line:?}"));
    let across = watched.logo.width.div_ceil(CELL);
    let covered: Vec<usize> = (y / CELL..=(y + height - 1) / CELL)
        .flat_map(|row| {
            (x / CELL..=(x + width - 1) / CELL).map(move |column| row * across + column)
        })
        .collect();
    let logo_changed = |taken: &&Taken| {
        taken
            .cells
            .as_ref()
            .is_none_or(|cells| covered.iter().any(|cell| cells.get(*cell) != Some(&0)))
    };
    let cleared = black_at_the_mode_set(&watched.taken, allowed);
    let last_held = watched
        .taken
        .iter()
        .rposition(|taken| !logo_changed(&taken))
        .unwrap_or(0);
    let at_once = said.contains(REVEALED_AT_ONCE);
    let early: Vec<_> = watched
        .taken
        .iter()
        .enumerate()
        .filter(|(index, taken)| {
            !cleared.contains(&taken.at)
                && logo_changed(taken)
                && (*index < last_held || (!at_once && !taken.revealed))
        })
        .map(|(_, taken)| taken.at)
        .collect();
    assert!(
        early.is_empty(),
        "the logo changed before the compositor revealed the session, at {early:?}\n{}",
        tail(said)
    );
    let served = watched
        .taken
        .iter()
        .filter(|taken| taken.serving && !taken.revealed)
        .count();
    println!(
        "the logo held, untouched, in {} pictures, {served} of them the compositor's handover \
         frame",
        watched.taken.iter().filter(|taken| !taken.revealed).count()
    );
}

/// That the screen went from the firmware's logo to the session with no
/// black picture, no text console and no jump between (decision 0269): the
/// logo stayed, untouched to the pixel, until the compositor revealed the
/// session -- through the compositor's taking the screen, whose handover
/// frame draws it where the firmware did --, and the session came through
/// pictures between black and its background; and the times from the
/// kernel's start, said for the record against GNOME's (measurement 0187).
/// On `display`, which decides how long the mode set may show black
/// ([`black_allowed`]).
pub(crate) fn handed_over_from_the_firmware(watched: &FromPowerOn, display: machine::Display) {
    let said = &watched.said;
    println!(
        "{} pictures from the firmware's logo, first {:?} after the machine started\n{}\n{}",
        watched.taken.len(),
        watched.logo_at,
        timeline(&watched.taken),
        the_session_s_lines(said)
    );
    assert!(
        !said.contains(CONSOLE_TAKEN),
        "the framebuffer console took the screen\n{}",
        tail(said)
    );
    let logo_line = said
        .lines()
        .find(|line| line.contains(LOGO_READ))
        .unwrap_or_else(|| panic!("the compositor read no logo\n{}", tail(said)));
    assert!(logo_line.contains("is the handover frame's"), "{logo_line}");
    let allowed = black_allowed(display);
    let cleared = black_at_the_mode_set(&watched.taken, allowed);
    let black: Vec<_> = watched
        .taken
        .iter()
        .filter(|taken| taken.black && !cleared.contains(&taken.at))
        .map(|taken| taken.at)
        .collect();
    assert!(
        black.is_empty(),
        "black pictures after the firmware's logo, at {black:?}\n{}",
        tail(said)
    );
    println!(
        "{} black picture(s) at the compositor's mode set on {display:?}, {allowed:?} allowed: \
         {cleared:?}",
        cleared.len()
    );
    the_logo_held_until_the_reveal(watched, logo_line, allowed);
    // The reveal is a passage, not a cut: the compositor flipped its first
    // frame and its last at least the desktop's one duration apart, as it
    // says from the presentation times of the frames it flipped. How many
    // frames fall between is the renderer's pace -- the software
    // rasteriser draws one in 0.1 to 0.25 s, about the passage's own time,
    // a GPU at 60 Hz twelve -- so every frame of a passage is judged by the
    // compositor's own tests, on a clock of their own (`tests/handover.rs`),
    // and here the count is said.
    // QEMU answers a picture as rarely as once a second while the software
    // rasteriser draws, too rarely to see the passage; the pictures that
    // did show the background part covered are counted beside.
    let passage = said
        .lines()
        .find_map(|line| Some(line.split_once(PASSAGE)?.1.trim()))
        .unwrap_or_else(|| panic!("the compositor said no reveal's frames\n{}", tail(said)));
    let (over, frames) = passage
        .split_once(" ms in ")
        .and_then(|(over, frames)| {
            Some((
                over.parse::<u64>().ok()?,
                frames.strip_suffix(" frames")?.parse::<u64>().ok()?,
            ))
        })
        .unwrap_or_else(|| panic!("no time and frames in {passage:?}"));
    let between = watched
        .taken
        .iter()
        .filter(|taken| taken.between > 0.5)
        .count();
    println!(
        "the session was revealed over {passage}; {between} picture(s) between the handover \
         frame and the session"
    );
    let duration = u64::from(atomos_motion::MILLISECONDS);
    assert!(
        frames >= 2 && over >= duration,
        "the session jumped in: {frames} frames over {over} ms from covered to shown"
    );
    // The session shown: the screen no longer the handover frame, which is
    // black but for the logo, and the session's background on it -- beside
    // the windows of the apps the session starts, which may have drawn by
    // then and cover part of it.
    let black = watched.last.share_of([0, 0, 0], 0);
    let background = watched.last.share_of(BACKGROUND, 0);
    assert!(
        black < 0.1 && background > 0.1,
        "the session is not shown: {black:.3} of the screen is black, {background:.3} the \
         background, the commonest colour {:?}",
        watched.last.commonest()
    );
    let kernel = |marker: &str| {
        said_at(said, marker).unwrap_or_else(|| panic!("never said {marker:?}\n{}", tail(said)))
    };
    assert!(
        !said.contains(REVEALED_AT_THE_DEADLINE),
        "the screen was held covered until the handover frame's deadline\n{}",
        tail(said)
    );
    let serving_at = kernel(SERVING);
    let (how, revealed_at) = said_at(said, REVEALED).map_or_else(
        || {
            (
                "no client of the compositor's own: from its first frame",
                kernel(REVEALED_AT_ONCE),
            )
        },
        |at| ("a client drew", at),
    );
    println!(
        "from the kernel's start: the compositor served and drew the handover frame at \
         {serving_at:?}; the session was revealed from {revealed_at:?}, {:?} after it served \
         ({how})",
        revealed_at.saturating_sub(serving_at)
    );
}

/// The kernel's clock ticks a second in `/proc/<pid>/stat`: `USER_HZ`,
/// 100 on every x86 kernel, which a process's start time is counted in.
const USER_HZ: f64 = 100.0;

/// What the compositor costs on the reference VM, from what the machine
/// says of it (decision 0269, measurement 0187): the time from its
/// process's start to its first frame -- its serving line, said once the
/// handover frame was drawn and flipped, by the kernel's clock --, which
/// holds its EGL display's and context's creation, its renderer's shaders
/// and the logo's read, not told apart; and its proportional set size once
/// the session is revealed, read from `/proc` by root, whose key the build
/// made (`root`): the compositor is undumpable, so its `/proc/<pid>` is
/// closed to `ada`'s other processes (`atomos_compositor::lock_record`).
/// Said for the record, and held to be there.
pub(crate) fn the_compositor_s_cost(watched: &FromPowerOn, port: u16, root: &Path) {
    let (ran, read) = logged_in_as(
        "root",
        port,
        root,
        "pid=$(systemctl show -p MainPID --value atomos-desktop.service) && \
         cat /proc/$pid/stat && grep '^Pss:' /proc/$pid/smaps_rollup",
    );
    assert!(ran, "the compositor's process read from /proc: {read}");
    // The start time is the 22nd field, the 20th after the command's name
    // in its parentheses, which may hold spaces.
    let started = read
        .rsplit_once(')')
        .and_then(|(_, fields)| fields.split_whitespace().nth(19)?.parse::<f64>().ok())
        .map_or_else(
            || panic!("no start time in {read:?}"),
            |ticks| Duration::from_secs_f64(ticks / USER_HZ),
        );
    let pss = read
        .lines()
        .find_map(|line| {
            line.strip_prefix("Pss:")?
                .trim()
                .strip_suffix(" kB")?
                .trim()
                .parse::<u64>()
                .ok()
        })
        .unwrap_or_else(|| panic!("no Pss in {read:?}"));
    let served = said_at(&watched.said, SERVING)
        .unwrap_or_else(|| panic!("never said {SERVING:?}\n{}", tail(&watched.said)));
    assert!(
        served > started,
        "served at {served:?}, started at {started:?}"
    );
    println!(
        "the compositor: started {started:?} after the kernel, its first frame {:?} later \
         (EGL's display and context within it), {pss} KiB proportional set size once the \
         session is revealed",
        served.saturating_sub(started)
    );
}

/// What the compositor says once its content was concealed, before how
/// long it took and in how many frames.
const CONCEALED: &str = "the content was concealed over ";

/// What the compositor says once it left the handover frame on the screen
/// as it stopped (decision 0269).
const LEFT: &str = "the handover frame is left on the screen for its next holder";

/// What it says where the kernel refused to leave it there.
const NOT_LEFT: &str = "cannot leave the handover frame on the screen";

/// A session's compositor stopped while its session is in front -- `ada`,
/// whose process it is, sends it `SIGTERM` -- gives the screen up through
/// the handover frame (decision 0294): it conceals its content, then leaves
/// the handover frame on the screen by the kernel's
/// `DRM_IOCTL_MODE_CLOSEFB`, which the GPU's driver takes -- the frame the
/// screen's next holder takes over where it has the device open already,
/// as the login's wiring (M22.16, M22.17) has it -- and ends; systemd
/// starts the session again.
pub(crate) fn a_stopped_session_leaves_its_handover_frame(
    machine: &Machine,
    port: u16,
    key: &Path,
) {
    as_ada(
        port,
        key,
        "kill -TERM \"$(systemctl show -p MainPID --value atomos-desktop.service)\"",
        "the compositor asked to stop",
    );
    let said = plain(&machine.waiting_for(Timeout::Boot.duration(), |said| {
        let said = plain(said);
        said.contains(LEFT) || said.contains(NOT_LEFT)
    }));
    let lines = the_session_s_lines(&said);
    for (line, what) in [(CONCEALED, "concealed"), (LEFT, "left the handover frame")] {
        assert!(
            said.contains(line),
            "the session never {what} as it stopped:\n{lines}\n{}",
            tail(&said)
        );
    }
    assert!(!said.contains(NOT_LEFT), "{lines}");
    println!(
        "stopped: {}",
        said.lines()
            .find_map(|line| Some(line.split_once(CONCEALED)?.1.trim()))
            .unwrap_or_default()
    );
}

/// What `ada` reads of the session's unit: what systemd keeps for its
/// compositor across a restart, and how often it was started again.
const THE_UNIT_S_STORE: &str = "systemctl show -p FileDescriptorStoreMax -p NFileDescriptorStore \
     -p NRestarts -p ActiveState atomos-desktop.service";

/// What the compositor says once it took back the record of a session left
/// unlocked (`atomos_compositor::lock_record`).
const UNLOCKED_AGAIN: &str =
    "the session starts unlocked, as its compositor before this one left it";

/// A crash is no way past the lock (the security review's S3), and none
/// into it either, held on the machine: systemd keeps the compositor's
/// record of its lock -- one descriptor, in the session unit's store of
/// one -- and the compositor killed by `SIGKILL`, by `ada` whose process it is,
/// is started again, takes the record back, says that it starts unlocked
/// as the session was, and keeps the record; the screen shows the session
/// again, not a lock's solid colour. The case of a session killed while
/// locked needs a lock client on the machine (roadmap M22.109); the
/// compositor's own tests hold it (`tests/lock.rs`).
pub(crate) fn a_killed_compositor_takes_its_lock_s_record_back(
    machine: &Machine,
    port: u16,
    key: &Path,
) {
    let before = settled(machine, "the session before its compositor is killed");
    let kept = as_ada(port, key, THE_UNIT_S_STORE, "the unit's store read");
    for line in [
        "FileDescriptorStoreMax=1",
        "NFileDescriptorStore=1",
        "ActiveState=active",
    ] {
        assert!(kept.lines().any(|kept| kept == line), "{line}: {kept}");
    }
    let restarts = |said: &str| {
        said.lines()
            .find_map(|line| line.strip_prefix("NRestarts="))
            .and_then(|count| count.trim().parse::<u32>().ok())
            .unwrap_or_else(|| panic!("no restarts said: {said}"))
    };
    let first = restarts(&kept);
    as_ada(
        port,
        key,
        "kill -KILL \"$(systemctl show -p MainPID --value atomos-desktop.service)\"",
        "the compositor killed",
    );
    let said = plain(&machine.waiting_for(Timeout::Boot.duration(), |said| {
        plain(said).contains(UNLOCKED_AGAIN)
    }));
    let lines = the_session_s_lines(&said);
    assert!(said.contains(UNLOCKED_AGAIN), "{lines}");
    let again = as_ada(port, key, THE_UNIT_S_STORE, "the unit's store read again");
    assert_eq!(restarts(&again), first + 1, "{again}");
    for line in ["NFileDescriptorStore=1", "ActiveState=active"] {
        assert!(again.lines().any(|kept| kept == line), "{line}: {again}");
    }
    // The session's own picture, its windows drawn over its background,
    // as before -- never the one colour of a lock held by no lock screen,
    // which is the background's alone, and which a locked compositor never
    // leaves. Waited for, not waited to settle: the apps the session had
    // open are started again and may keep drawing. Which colour is the
    // commonest is not compared: the windows are laid out anew, and the
    // background and a window's may cover near the same share.
    let (colour_before, share_before) = before.commonest();
    assert!(
        share_before < 0.95,
        "only {colour_before:?} was shown: {share_before}"
    );
    let (colour, share) = first_screen_that(
        machine,
        "the session's own picture once its compositor was killed and is back",
        |picture| picture.commonest().1 < 0.95,
    )
    .commonest();
    println!(
        "killed and back: the commonest colour {colour:?} at {share:.3} of the screen, \
         {colour_before:?} at {share_before:.3} before"
    );
}

/// What `ada` reads of a session that cannot start, and of the unit its
/// failure starts: the session's unit's state and its result, the consoles'
/// unit's result, and the framebuffer console's name and whether it is
/// bound to the virtual consoles.
const AFTER_THE_FAILURE: &str = "systemctl show -p ActiveState -p Result atomos-desktop.service; \
     systemctl show -p Result -p ExecMainStatus -p ExecMainExitTimestampMonotonic \
     atomos-consoles.service | sed 's/^/consoles /'; \
     for console in /sys/class/vtconsole/vtcon*; do \
     echo \"vtconsole $(cat $console/bind) $(cat $console/name)\"; done";

/// A session that cannot start leaves no logo standing (decision 0269):
/// its compositor killed, by `ada` whose it is, each time systemd starts it
/// again, until the restarts pass systemd's start limit and the session's
/// unit fails for good; its failure starts the unit that puts every
/// console back on the screen, which the framebuffer console then holds
/// bound, and the screen shows a console rather than the logo or the
/// session's last frame.
pub(crate) fn a_session_that_cannot_start_gives_the_screen_to_the_consoles(
    machine: &Machine,
    port: u16,
    key: &Path,
) {
    let until = Instant::now() + Timeout::Boot.duration();
    let said = loop {
        let (_, said) = logged_in(
            port,
            key,
            &format!(
                "pid=$(systemctl show -p MainPID --value atomos-desktop.service); \
                 [ \"$pid\" -gt 0 ] && kill -KILL \"$pid\"; {AFTER_THE_FAILURE}"
            ),
        );
        if said.contains("ActiveState=failed") {
            break said;
        }
        assert!(
            Instant::now() < until,
            "the session never failed for good:\n{said}\n{}",
            tail(&plain(&machine.said()))
        );
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): the session's state asked over ssh every 300 ms; the event it should wait on instead: the user manager's line of the failure, watched on the serial console as said_times waits"
        )]
        std::thread::sleep(Duration::from_millis(300));
    };
    // The consoles' unit runs once the session's has failed: read until it
    // ran, within the bound.
    let ran = |said: &str| {
        said.lines().any(|line| {
            line.strip_prefix("consoles ExecMainExitTimestampMonotonic=")
                .is_some_and(|at| at.trim() != "0")
        })
    };
    let mut said = said;
    while !ran(&said) {
        assert!(
            Instant::now() < until,
            "the consoles' unit never ran:\n{said}\n{}",
            tail(&plain(&machine.said()))
        );
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): the session's state asked over ssh every 300 ms; the event it should wait on instead: the user manager's line of the failure, watched on the serial console as said_times waits"
        )]
        std::thread::sleep(Duration::from_millis(300));
        said = as_ada(port, key, AFTER_THE_FAILURE, "the state after the failure");
    }
    println!("after the session failed for good:\n{said}");
    for line in [
        "ActiveState=failed",
        "consoles Result=success",
        "consoles ExecMainStatus=0",
    ] {
        assert!(
            said.lines().any(|said| said.trim() == line),
            "{line:?} in\n{said}"
        );
    }
    assert!(
        said.lines()
            .any(|line| line.starts_with("vtconsole 1 ") && line.contains("frame buffer device")),
        "the framebuffer console is not bound to the consoles:\n{said}"
    );
    let screen = machine
        .screen()
        .unwrap_or_else(|error| panic!("the screen: {}", atomos_error::said(&error)));
    let console = screen.share_of([0, 0, 0], 0);
    assert!(
        console > 0.5,
        "the screen shows no console: {console:.3} of it black, the commonest colour {:?}",
        screen.commonest()
    );
}

/// The compositor as ada's session's unit starts it (M12.1), read from the
/// process itself through `port` with `root`'s key: its own program, told
/// her bus by its address on its command line, and the session's target it
/// starts there once it serves (M0.203); its runtime directory the
/// one systemd names for the unit, and of the session's variables PAM set
/// none it could not reach; and its socket in that directory, hers.
pub(crate) fn the_compositor_is_told_its_session_by_systemd(port: u16, root: &Path) {
    use super::SESSION_VARIABLES;

    let as_root = |script: &str| super::pooled::as_root(port, root, script).trim().to_owned();
    let process = as_root("systemctl show -p MainPID --value atomos-desktop.service");
    let words = as_root(&format!("tr '\\0' ' ' < /proc/{process}/cmdline"));
    println!("the compositor's command line: {words}");
    assert_eq!(
        words,
        format!(
            "{} --bus unix:path=/run/atomos-desktop/bus --session-target atomos-desktop.target",
            atomos_programs::COMPOSITOR.path
        )
    );
    let told = as_root(&format!(
        "tr '\\0' '\\n' < /proc/{process}/environ | grep -E '^{SESSION_VARIABLES}=' | sort"
    ));
    println!("the compositor's session variables:\n{told}");
    assert_eq!(told, "RUNTIME_DIRECTORY=/run/atomos-desktop", "{told}");
    let socket = as_root("stat -c '%n %F %U %a' /run/atomos-desktop/wayland-1");
    println!("the compositor's socket: {socket}");
    assert!(
        socket.starts_with("/run/atomos-desktop/wayland-1 socket ada "),
        "{socket}"
    );
}

/// Runs `script` as `ada`, in a login of hers, and fails saying `what`
/// where it fails.
pub(crate) fn as_ada(port: u16, key: &Path, script: &str, what: &str) -> String {
    let (ran, said) = logged_in(port, key, script);
    assert!(ran, "{what}: {said}");
    said
}

/// `names` -- units' names -- as words of a shell's command line, each in
/// single quotes: an app's unit's name holds `\x2d` for each `-` of its ID
/// (`atomos_peer::unit::app_unit`), which the shell, unquoted, reads as
/// `x2d`, and never a single quote.
pub(crate) fn quoted(names: &[String]) -> String {
    names
        .iter()
        .map(|name| {
            assert!(!name.contains('\''), "a unit's name with a quote: {name}");
            format!("'{name}'")
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// A client of the compositor in `ada`'s session, spoken to from the test:
/// `socat` joins the standard input and output of a login of hers, carried
/// by SSH, to the session's Wayland socket -- by its path in the session
/// unit's runtime directory, as the apps connect to it -- so that the
/// requests the test writes are a client's of the machine's compositor, as
/// hostile as the test makes them, and the events the compositor sends it
/// come back.
struct Hostile {
    /// The client's process on the machine, `socat`'s, as the
    /// compositor names it.
    pid: u32,
    /// The login, ended with the client.
    login: std::process::Child,
    /// The client's requests, written into the login.
    requests: std::process::ChildStdin,
    /// What the compositor sends the client, as it comes.
    heard: std::sync::mpsc::Receiver<Vec<u8>>,
    /// Everything it sent so far.
    sent: Vec<u8>,
}

impl Hostile {
    /// A client connected, its registry asked for as id 2, and the
    /// compositor's `wl_compositor` bound as id 3 once the registry
    /// announced it. What `socat` and SSH say goes to `said`, the login's
    /// process first, which `socat` becomes.
    fn connected(port: u16, key: &Path, said: &Path) -> Self {
        let mut login = atomos_testkit::run::command("ssh")
            .arg("-i")
            .arg(key)
            .args([
                "-o",
                "StrictHostKeyChecking=no",
                "-o",
                "UserKnownHostsFile=/dev/null",
                "-o",
                "BatchMode=yes",
                "-o",
                "ConnectTimeout=10",
                "-p",
                &port.to_string(),
                "ada@127.0.0.1",
                &format!(
                    "echo \"process $$\" >&2; exec socat - UNIX-CONNECT:{}",
                    atomos_modules::desktop::SOCKET
                ),
            ])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::fs::File::create(said).expect("a file for what it says"))
            .spawn()
            .expect("ssh runs; the effect stage checks that it is installed");
        let requests = login.stdin.take().expect("its input");
        let mut events = login.stdout.take().expect("its output");
        let (send, heard) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut buffer = [0_u8; 4096];
            while let Ok(read @ 1..) = events.read(&mut buffer) {
                if send
                    .send(buffer.get(..read).unwrap_or_default().to_vec())
                    .is_err()
                {
                    return;
                }
            }
        });
        let mut client = Self {
            pid: 0,
            login,
            requests,
            heard,
            sent: Vec::new(),
        };
        client.write(&[wire::get_registry(2), wire::sync(3)].concat());
        let heard = client.until("the registry's globals", |events| {
            events
                .iter()
                .any(|event| (event.object, event.opcode) == (wire::DISPLAY, 1))
        });
        let (name, _, _) = wire::globals(&heard, 2)
            .into_iter()
            .find(|(_, interface, _)| interface == "wl_compositor")
            .unwrap_or_else(|| {
                panic!(
                    "no compositor announced: heard {heard:?}; the login said: {}",
                    std::fs::read_to_string(said).unwrap_or_default()
                )
            });
        client.write(&wire::bind(2, name, "wl_compositor", 4, 3));
        // Said before `socat` started, which answered the registry since.
        let login = std::fs::read_to_string(said).unwrap_or_default();
        client.pid = login
            .lines()
            .find_map(|line| line.strip_prefix("process "))
            .and_then(|pid| pid.trim().parse().ok())
            .unwrap_or_else(|| panic!("the login said no process: {login}"));
        client
    }

    /// Writes `requests`; fails where the client is gone.
    fn write(&mut self, requests: &[u8]) {
        self.requests
            .write_all(requests)
            .expect("the client's requests written");
    }

    /// Every event the compositor sent the client, once `done` judges them
    /// whole or the connection ended; fails naming `what` where neither
    /// comes.
    fn until(&mut self, what: &str, done: impl Fn(&[wire::Event]) -> bool) -> Vec<wire::Event> {
        let deadline = Instant::now() + Timeout::Boot.duration();
        loop {
            let ended = loop {
                match self.heard.try_recv() {
                    Ok(bytes) => self.sent.extend(bytes),
                    Err(std::sync::mpsc::TryRecvError::Empty) => break false,
                    Err(std::sync::mpsc::TryRecvError::Disconnected) => break true,
                }
            };
            let events = wire::events(&self.sent);
            if ended || done(&events) {
                return events;
            }
            assert!(Instant::now() < deadline, "{what}: no answer: {events:?}");
            #[expect(
                clippy::disallowed_methods,
                reason = "debt (ci/pauses.tsv): the compositor's events for the hostile client, the reader thread's channel looked at every 100 ms; the event it should wait on instead: the channel's own recv_timeout, the reader's word as bytes arrive"
            )]
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    /// Asks for a `wl_display.sync` on the new object `callback` and waits
    /// for its answer: `None`, or the `wl_display.error` the client was told
    /// first.
    fn answered(&mut self, callback: u32) -> Option<(u32, String)> {
        // Written in vain once the client was ended; the error is still read.
        let _asked = self.requests.write_all(&wire::sync(callback));
        let events = self.until(&format!("the callback {callback}"), |events| {
            wire::error(events).is_some()
                || events
                    .iter()
                    .any(|event| (event.object, event.opcode) == (callback, 0))
        });
        wire::error(&events)
    }

    /// Ends the login, and with it the client.
    fn hang_up(mut self) {
        drop(self.requests);
        let _killed = self.login.kill();
        let _ = self.login.wait();
    }
}

/// Hostile clients of the compositor on the machine, each ended alone
/// (roadmap M22.8): the program says first it was built to unwind -- the
/// `release-compositor` profile the release builds it with -- and what of
/// the processor time its clients are charged; a client that floods it
/// with requests, then one that holds more objects than it keeps for one,
/// are disconnected, each line naming the client's process and the bound
/// it passed, and those two are the only clients ended -- the second,
/// which made the compositor allocate while the session's memory was at
/// its bound, by its objects and not by the processor time the machine
/// took; the compositor serving when they came serves on, the screen
/// still showing the session's apps, kept as `survived.ppm` in `at`.
pub(crate) fn hostile_clients_end_alone(machine: &Machine, port: u16, key: &Path, at: &Path) {
    until_logged_in(machine, port, key);
    let console = plain(&machine.said());
    let served = console
        .lines()
        .filter(|line| line.contains(SERVING))
        .count();
    assert!(
        console
            .contains("a failure in one client's request ends that client alone: built to unwind"),
        "the compositor was not built to unwind\n{}",
        tail(&console)
    );
    // What a client's processor budget leaves out, and where from: the
    // session's control group's stalls; not the processors' times, which
    // the hardening baseline's `ProcSubset=pid` keeps from the compositor.
    let charged = console
        .lines()
        .find_map(|line| {
            line.split_once("a client is charged only ")
                .map(|(_, said)| said)
        })
        .unwrap_or_else(|| {
            panic!(
                "the compositor said not what it charges\n{}",
                tail(&console)
            )
        });
    let measured = charged
        .strip_prefix(
            "the processor time its requests used: the hypervisor's time left out, the \
             processors' steal not measured here; memory stalls left out as far as the thread \
             spent them in the kernel, the control group's stalls from \
             /sys/fs/cgroup/user.slice/",
        )
        .and_then(|group| group.strip_suffix("/memory.pressure"));
    assert!(measured.is_some(), "the compositor charges {charged}");
    let flood = a_flood_is_ended(machine, port, key, at);
    let objects = a_client_past_its_objects_is_ended(machine, port, key, at);
    let console = plain(&machine.said());
    assert_eq!(
        ended(&console),
        [
            (Some(flood), Bound::Processor),
            (Some(objects), Bound::Objects)
        ],
        "the clients ended are not the hostile ones alone\n{}",
        tail(&console)
    );
    // The compositor serving when they came serves on: it never said so
    // again, and the session's apps are still on the screen.
    let console = plain(&machine.said());
    assert_eq!(
        console
            .lines()
            .filter(|line| line.contains(SERVING))
            .count(),
        served,
        "the compositor started again\n{}",
        tail(&console)
    );
    let survived = settled(machine, "the session after the hostile clients");
    let picture = at.join("survived.ppm");
    std::fs::write(&picture, survived.ppm()).expect("the picture kept");
    println!(
        "the session after the hostile clients: {}",
        picture.display()
    );
    assert!(
        survived.share_of(BACKGROUND, 2) < 0.95,
        "the session's apps are gone from the screen: mostly {:?}, kept at {}",
        survived.commonest(),
        picture.display()
    );
}

/// The bound a client was ended for, as the compositor's line says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Bound {
    /// The processor time of one dispatch, or of its dispatches within the
    /// window.
    Processor,
    /// The objects one client may hold.
    Objects,
    /// Another: a failure in serving it.
    Other,
}

/// The clients the compositor ended, as the console says them: each
/// one's process, where the compositor knew it, and the bound it passed,
/// in order.
fn ended(console: &str) -> Vec<(Option<u32>, Bound)> {
    console
        .lines()
        .filter_map(|line| {
            let (who, why) = line.split_once(" was disconnected: ")?;
            let pid = match who.rsplit_once("the client of process ") {
                Some((_, pid)) => Some(pid.parse().ok()?),
                None if who.ends_with("a client") => None,
                None => return None,
            };
            let bound = if why.starts_with("one dispatch of its requests kept the compositor for ")
                || why.starts_with("its dispatches kept the compositor for ")
            {
                Bound::Processor
            } else if why.starts_with("it held ") {
                Bound::Objects
            } else {
                Bound::Other
            };
            Some((pid, bound))
        })
        .collect()
}

/// A client that floods the compositor is disconnected, said on the
/// console with its process: a surface, and a region of a thousand
/// rectangles set as its opaque region without end -- each request makes
/// the compositor copy the region, which costs it far more than writing the
/// request costs the client, so that its socket never runs empty. Its
/// process.
fn a_flood_is_ended(machine: &Machine, port: u16, key: &Path, at: &Path) -> u32 {
    let Hostile {
        pid,
        mut login,
        mut requests,
        ..
    } = Hostile::connected(port, key, &at.join("flood.said"));
    let mut made = wire::message(3, 0, &[4]);
    made.extend(wire::message(3, 1, &[5]));
    for rectangle in 0..1000 {
        made.extend(wire::message(5, 1, &[rectangle * 2, 0, 1, 1]));
    }
    let opaque = wire::message(4, 4, &[5]).repeat(256);
    let writer = std::thread::spawn(move || {
        if let Err(error) = requests.write_all(&made) {
            return error.kind();
        }
        loop {
            if let Err(error) = requests.write_all(&opaque) {
                return error.kind();
            }
        }
    });
    let deadline = Instant::now() + Timeout::Boot.duration();
    while !writer.is_finished() {
        assert!(
            Instant::now() < deadline,
            "the flooding client was never disconnected\n{}",
            tail(&plain(&machine.said()))
        );
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): the flooding client's writer ended, its thread looked at every 100 ms; the event it should wait on instead: a channel the writer sends on as its write fails, received within the bound"
        )]
        std::thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(
        writer.join().expect("the writer"),
        std::io::ErrorKind::BrokenPipe
    );
    let _killed = login.kill();
    let _ = login.wait();
    said_on_the_console(
        machine,
        &format!("the client of process {pid} was disconnected: "),
    );
    pid
}

/// A client past the objects the compositor keeps for one is told
/// `wl_display.no_memory` and disconnected, said on the console:
/// `wl_display`, the registry, the compositor, a surface and the regions,
/// the bound filled a recount's worth at a time, each answered and a
/// quarter of the window apart, so that no dispatch comes near the
/// deadline and the client is not taken for one that hogs the compositor;
/// then one region more. Its process.
fn a_client_past_its_objects_is_ended(machine: &Machine, port: u16, key: &Path, at: &Path) -> u32 {
    let mut client = Hostile::connected(port, key, &at.join("objects.said"));
    let pid = client.pid;
    client.write(&wire::message(3, 0, &[4]));
    let regions = u32::try_from(quota::OBJECTS - 4).expect("ids");
    let ids: Vec<u32> = (5..5 + regions).collect();
    for chunk in ids.chunks(clients::RECOUNT) {
        let made: Vec<u8> = chunk
            .iter()
            .flat_map(|id| wire::message(3, 1, &[*id]))
            .collect();
        client.write(&made);
        let callback = chunk.last().expect("a region") + 1;
        assert_eq!(client.answered(callback), None);
        #[expect(
            clippy::disallowed_methods,
            reason = "the hostile client's own pacing, the case's subject: a quarter of the dispatch window between its batches, so that no dispatch comes near the deadline"
        )]
        std::thread::sleep(quota::DISPATCH_WINDOW / 4);
    }
    // Messages enough that the client is counted again, each of which
    // makes nothing: `wl_surface.set_buffer_scale`.
    let counted = wire::message(4, 8, &[1]).repeat(clients::RECOUNT);
    client.write(&counted);
    assert_eq!(client.answered(5 + regions), None);
    let mut past = wire::message(3, 1, &[5 + regions]);
    past.extend(&counted);
    client.write(&past);
    assert_eq!(
        client.answered(6 + regions),
        Some((
            2,
            "the client holds more objects than the compositor keeps for one".to_owned()
        ))
    );
    client.hang_up();
    said_on_the_console(
        machine,
        &format!(
            "the client of process {pid} was disconnected: it held {} objects, past the {} a \
             client may",
            quota::OBJECTS + 1,
            quota::OBJECTS
        ),
    );
    pid
}

/// Waits until the console has a line with `what` in it.
fn said_on_the_console(machine: &Machine, what: &str) {
    let deadline = Instant::now() + Timeout::Boot.duration();
    loop {
        let console = plain(&machine.said());
        if let Some(line) = console.lines().find(|line| line.contains(what)) {
            println!("{line}");
            return;
        }
        assert!(
            Instant::now() < deadline,
            "the console never said {what:?}\n{}",
            tail(&console)
        );
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): a line on the serial console, the console's log read again every half second; the event it should wait on instead: the serial log's growth, told by inotify's IN_MODIFY on the file QEMU writes the console to, each growth read once"
        )]
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// A value of a person's setting, as dconf keeps it.
#[derive(Debug, Clone, Copy)]
enum Setting {
    /// A boolean, `b`.
    Boolean(bool),
    /// A string, `s` -- an enumeration's too, by its nick.
    String(&'static str),
}

impl Setting {
    /// The value as a `GVariant` variant: its own bytes -- a boolean's one,
    /// a string's with its closing zero -- a zero, and its type.
    fn variant(self) -> Vec<u8> {
        let mut bytes = match self {
            Self::Boolean(value) => vec![u8::from(value)],
            Self::String(value) => [value.as_bytes(), &[0]].concat(),
        };
        bytes.push(0);
        bytes.push(match self {
            Self::Boolean(_) => b'b',
            Self::String(_) => b's',
        });
        bytes
    }
}

/// `ada`'s settings every picture of the screen is taken with, each a key
/// by its dconf path and its value: what makes an app draw one picture, the
/// same at any moment, where it would draw another by a timer or by the
/// time of day.
const FOR_THE_PICTURES: [(&str, Setting); 3] = [
    // `org.gnome.desktop.interface`'s `cursor-blink`, off: GTK reads it
    // through GSettings, the schema being on the machine, and draws the
    // caret of a text it has the focus in shown, never hidden -- as every
    // reference has it. Blinking, it is hidden for 0.8 of each 1.2 seconds
    // until ten seconds after the focus (the Calculator's 50 pixels, the
    // Text Editor's 17). Decision 0225 decided the same of its key scenes
    // (M22.102): a blink is a frame nobody asked for.
    (
        "/org/gnome/desktop/interface/cursor-blink",
        Setting::Boolean(false),
    ),
    // The Clocks' page, `panel`, the Alarms page, which the Clocks open on:
    // its empty state is the same at any hour, where the World page shows
    // the time of day. Set, not chosen by a key (`Alt+2`): a key makes GTK
    // show the focus outline of the button the focus is on for about three
    // seconds (856 pixels about "Add Alarm..."), which a picture taken
    // after three still seconds held; set, the page is drawn as it opens.
    ("/de/ts13/atomos/Clocks/panel", Setting::String("alarm")),
    // The System Monitor's page, `current-tab`, its File Systems, which it
    // opens on: the Resources page's graphs and the Processes page's table
    // move every second, so that a screen it is on never stays the same --
    // the session's ten apps after the hostile clients, the System Monitor
    // above them on the Resources page, never settled (2026-12-22, two runs
    // of four). Its sizes are left out of its picture ([`MEASURED`]).
    (
        "/de/ts13/atomos/SystemMonitor/current-tab",
        Setting::String("disks"),
    ),
];

/// Sets `ada`'s [`FOR_THE_PICTURES`]: her own settings, written as a
/// settings app writes them, through dconf's service on her bus, before any
/// app the test starts and any picture it takes. The apps the session
/// started at boot follow each change as GSettings tells them. Waits until
/// she can log in first.
pub(crate) fn her_settings_for_the_pictures(machine: &Machine, port: u16, key: &Path) {
    until_logged_in(machine, port, key);
    for (setting, value) in FOR_THE_PICTURES {
        let change = changeset(setting, value);
        let bytes: Vec<String> = change.iter().map(u8::to_string).collect();
        let tag = as_ada(
            port,
            key,
            &format!(
                "busctl --user call ca.desrt.dconf /ca/desrt/dconf/Writer/user \
                 ca.desrt.dconf.Writer Change ay {} {}",
                change.len(),
                bytes.join(" ")
            ),
            &format!("ada's {setting} could not be set"),
        );
        // The writer answers the change's tag, a string, once it is written.
        assert!(
            tag.starts_with("s \""),
            "dconf's writer answered {setting}'s change other than with its tag: {tag}"
        );
    }
}

/// A change of one key, as dconf's writer takes it
/// (`ca.desrt.dconf.Writer.Change`, `dconf_changeset_serialise`): the
/// `GVariant` `a{smv}` holding `key` and `value`, in the serialisation's
/// normal form (GLib's "`GVariant` Serialisation"). The entry is the key
/// with its closing zero, padding to the variant's alignment of eight, the
/// maybe's one child -- the variant ([`Setting::variant`]) -- with the
/// maybe's closing zero, and the key's end as the entry's one framing
/// offset; the array is the entry and its end, its one framing offset. Each
/// offset is a byte, which holds for an array of up to 255 bytes.
fn changeset(key: &str, value: Setting) -> Vec<u8> {
    let mut entry = key.as_bytes().to_vec();
    entry.push(0);
    let key_end = entry.len();
    entry.resize(entry.len().next_multiple_of(8), 0);
    entry.extend_from_slice(&value.variant());
    entry.push(0);
    let entry_end = entry.len() + 1;
    let offsets = [key_end, entry_end].map(|offset| {
        u8::try_from(offset)
            .ok()
            .filter(|offset| *offset < u8::MAX)
            .unwrap_or_else(|| panic!("{key}'s change is too long for offsets of a byte"))
    });
    entry.extend_from_slice(&offsets);
    entry
}

/// Waits until `ada` can log in over SSH.
fn until_logged_in(machine: &Machine, port: u16, key: &Path) {
    let until = Instant::now() + Timeout::Boot.duration();
    while !logged_in(port, key, "true").0 {
        assert!(
            Instant::now() < until,
            "ada could not log in:\n{}",
            tail(&plain(&machine.said()))
        );
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): ada's first login over ssh after the boot, asked again every three seconds; the event it should wait on instead: systemd-user-sessions' start, which lifts /run/nologin for every user but root, on the serial console (the serial log's growth, told by inotify's IN_MODIFY on the file QEMU writes the console to, each growth read once), after which the login is asked once"
        )]
        std::thread::sleep(Duration::from_secs(3));
    }
}

/// The unit of every app of the kit, in the order of the table of programs:
/// the unit the session starts it as, named by the one writer of an app's
/// unit's name (`atomos_peer::unit::app_unit`).
pub(crate) fn app_units() -> Vec<String> {
    atomos_programs::desktop()
        .into_iter()
        .filter(|program| program.role == atomos_programs::Role::App)
        .filter_map(|app| app.identifier)
        .map(atomos_peer::unit::app_unit)
        .collect()
}

/// Every app of the kit the session started, each running once it came
/// up after the compositor that serves now started -- an app still active
/// from a compositor before it is none of this one's (roadmap M0.203) --
/// and still the same run a second later, the image's claims answered and
/// `ada` logged in to over SSH first: their units. An app is active once it
/// owns its name on the session bus, which GLib takes before GTK opens the
/// display; one that then failed to connect has ended, or runs again, by
/// the read after.
pub(crate) fn the_session_s_apps_run(machine: &Machine, port: u16, key: &Path) -> Vec<String> {
    // The image's claims answered first: one of them kills the workload and
    // starts it again (`layers:lower_layers_serve`), the person's session
    // among it, which a screen read meanwhile would see go.
    let said = plain(&machine.until(&["TESTD summary"], Timeout::Boot.duration()));
    assert!(
        said.contains("TESTD summary"),
        "the image's claims were not all answered:\n{}",
        tail(&said)
    );
    until_logged_in(machine, port, key);
    let units = app_units();
    // The session started every one: each is running, once it has come
    // up -- a unit still starting says `activating`, and ten apps starting
    // beside the compositor on a busy machine take their time. Each unit's
    // state and the moment it came up are read, with the moment the
    // compositor's process started, on the one clock both managers keep.
    let up_by = Instant::now() + Timeout::Start.duration();
    let mut before: Option<String> = None;
    loop {
        let (_, said) = logged_in(
            port,
            key,
            &format!(
                "systemctl show -p ExecMainStartTimestampMonotonic atomos-desktop.service && \
                 systemctl --user show -p Id -p ActiveState -p ActiveEnterTimestampMonotonic {}",
                quoted(&units)
            ),
        );
        let up = came_up_after_the_compositor(&said);
        if units.iter().all(|unit| up.contains(&unit.as_str())) {
            // The same runs as a read before: each came up once and stayed.
            if before.as_deref() == Some(said.as_str()) {
                return units;
            }
            before = Some(said.clone());
        } else {
            before = None;
        }
        assert!(
            Instant::now() < up_by,
            "the session's apps did not all come up after the compositor that serves now \
             started:\n{said}"
        );
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): every app unit of the session active, asked of ada's service manager over ssh every second; the event it should wait on instead: each unit's start as her service manager says it, the JobRemoved signal for it on her session bus, watched by one `busctl --user monitor` over a single ssh session"
        )]
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// The units `said` names active since after the compositor's process
/// started: `said` is `systemctl show`'s `ExecMainStartTimestampMonotonic`
/// of the session's unit, then the person's manager's `Id`, `ActiveState`
/// and `ActiveEnterTimestampMonotonic` of each unit, a block each.
fn came_up_after_the_compositor(said: &str) -> Vec<&str> {
    fn value<'a>(block: &'a str, key: &str) -> Option<&'a str> {
        block
            .lines()
            .find_map(|line| line.strip_prefix(key)?.strip_prefix('='))
            .map(str::trim)
    }
    let Some(compositor) =
        value(said, "ExecMainStartTimestampMonotonic").and_then(|at| at.parse::<u64>().ok())
    else {
        return Vec::new();
    };
    said.split("\n\n")
        .filter(|block| value(block, "ActiveState") == Some("active"))
        .filter(|block| {
            value(block, "ActiveEnterTimestampMonotonic")
                .and_then(|at| at.parse::<u64>().ok())
                .is_some_and(|at| at > compositor)
        })
        .filter_map(|block| value(block, "Id"))
        .collect()
}

/// Every app of the kit stopped, as a claim that needs the screen to
/// itself begins, whatever the claims before it left open: the screen,
/// once still, is the compositor's background alone, and is returned.
pub(crate) fn every_app_stopped(machine: &Machine, port: u16, key: &Path) -> Picture {
    let units = app_units();
    as_ada(
        port,
        key,
        &format!("systemctl --user stop {}", quoted(&units)),
        "the apps could not be stopped",
    );
    let empty = settled(machine, "no app on the screen");
    assert!(
        empty.share_of(BACKGROUND, 2) > 0.99,
        "the screen is not the compositor's background alone: mostly {:?}",
        empty.commonest()
    );
    empty
}

/// Every app of the kit, started alone in the session by `ada`'s service
/// manager, draws its window: the screen, once still, is held to the app's
/// reference picture. The apps the session started are stopped first, so
/// that each is alone on the screen. The session's memory, idle with no
/// app, and each app's, idle and alone once it has drawn, are held to their
/// budgets (measurement 0186), read as root with `root`'s key.
pub(crate) fn every_app_draws(
    machine: &Machine,
    port: u16,
    (key, root): (&Path, &Path),
    screens: &Path,
) {
    let budgets = memory_budgets::budgets();
    let ask = |script: &str, what: &str| as_ada(port, key, script, what);
    let read = |when: &str| readout(port, root, when);
    let as_root = |script: &str| super::pooled::as_root(port, root, script);
    let units = the_session_s_apps_run(machine, port, key);
    every_app_stopped(machine, port, key);
    memory_budgets::the_session_s_memory(&budgets, &ask, &as_root, &read);
    let references = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/desktop");
    let apps = atomos_programs::desktop()
        .into_iter()
        .filter(|program| program.role == atomos_programs::Role::App);
    for (index, (app, unit)) in apps.zip(&units).enumerate() {
        let started = Instant::now();
        let since = machine.said().lines().count();
        as_ada(
            port,
            key,
            &format!("systemctl --user start '{unit}'"),
            &format!("{} could not be started", app.name),
        );
        if let Some((_, lines)) = ANSWERED.iter().find(|(name, _)| *name == app.name) {
            until_answered(machine, (app.name, since), lines);
        }
        // Drawn: the screen is the background no more, and still.
        let deadline = Instant::now() + Timeout::Boot.duration();
        let drawn = loop {
            let shown = settled(machine, app.name);
            if shown.share_of(BACKGROUND, 2) < 0.95 {
                break shown;
            }
            assert!(
                Instant::now() < deadline,
                "{} drew no window\n{}",
                app.name,
                tail(&plain(&machine.said()))
            );
            #[expect(
                clippy::disallowed_methods,
                reason = "debt (ci/pauses.tsv): an app's window drawn, the screen settled again every second until it is not the background; the event it should wait on instead: the display's updates as QEMU sends them -- the framebuffer updates a VNC client of the machine's display is told -- each picture checked as it comes"
            )]
            std::thread::sleep(Duration::from_secs(1));
        };
        let reference = references.join(format!("{}.ppm.gz", app.name));
        let drawn = unmeasured(drawn, app.name);
        let kept = kept_picture(app.name, &drawn);
        let held = atomos_testkit::screen::held_to(&drawn, &reference, SLACK)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        screens_kept(screens, app.name, &drawn, &reference);
        // How long it took to be still, for the record: a caret blinking
        // keeps a window from being still until GTK ends its blink, ten
        // seconds after the focus.
        println!(
            "{}: {held}, still {:?} after its start",
            app.name,
            started.elapsed()
        );
        assert!(
            held.holds(),
            "{} drew other than {}: {held}; {}",
            app.name,
            reference.display(),
            look_at(&kept)
        );
        // The breakers once, on the first app.
        memory_budgets::an_app_s_memory(&budgets, (app, unit), index == 0, &ask, &read);
        as_ada(
            port,
            key,
            &format!("systemctl --user stop '{unit}'"),
            &format!("{} could not be stopped", app.name),
        );
        let _ = settled(machine, "the app gone");
    }
}

/// The apps whose first screen waits on an answer from elsewhere, each with
/// the lines its journal says once that screen is defined: the Camera's on
/// its portal's and the cameras' answer, or the bus's lack of a portal --
/// its window's state unserved, refused, absent, viewing or failed
/// (`atomos_camera::window::said_state`), the
/// spinner of its asking before them. The test waits for one of them, an
/// event of the app's own, never a time, before it looks at the screen.
const ANSWERED: &[(&str, &[&str])] = &[(
    "atomos-camera",
    &[
        "the window's state: unserved",
        "the window's state: refused",
        "the window's state: absent",
        "the window's state: viewing",
        "the window's state: failed",
    ],
)];

/// Waits until the program `name`, started once the machine had said
/// `since` lines, says one of `lines` -- read where the test image's journal
/// is forwarded, the machine's console (`atomos-camera[<pid>]: <line>`),
/// which a person's own login cannot read of the journal -- within
/// [`Timeout::Start`]; the line is printed.
fn until_answered(machine: &Machine, (name, since): (&str, usize), lines: &[&str]) {
    let tag = format!("{name}[");
    let answered = |said: &str| {
        said.lines()
            .skip(since)
            .find(|line| line.contains(&tag) && lines.iter().any(|wanted| line.contains(wanted)))
            .map(str::to_owned)
    };
    let said = machine.waiting_for(Timeout::Start.duration(), |said| answered(said).is_some());
    let line = answered(&said)
        .unwrap_or_else(|| panic!("{name} said none of {lines:?}:\n{}", tail(&plain(&said))));
    println!("{line}");
}

/// Keeps `drawn`, the screen `name` was held to its reference by, and that
/// reference, in `screens` -- `<name>.drawn.ppm` and
/// `<name>.reference.ppm` -- where a test that fails leaves them for a look.
fn screens_kept(screens: &Path, name: &str, drawn: &Picture, reference: &Path) {
    let written = |file: String, picture: &Picture| {
        let path = screens.join(file);
        std::fs::write(&path, picture.ppm()).unwrap_or_else(|error| {
            panic!(
                "{} could not be kept: {}",
                path.display(),
                atomos_error::said(&error)
            )
        });
    };
    written(format!("{name}.drawn.ppm"), drawn);
    if let Ok(reference) = atomos_testkit::screen::reference(reference, "ATOMOS_BLESS=1 writes it")
    {
        written(format!("{name}.reference.ppm"), &reference);
    }
}

/// An alarm rung while the Clocks are closed opens them, where no
/// notification server runs to show its Stop and Snooze: the stand-in for
/// the notification daemon (M22.12). The alarm, set through the alarm
/// service's interface to ring two minutes on, rings; the bus starts the
/// Clocks for their name by their unit, and their window -- the ringing
/// page -- is on the screen; then the alarm is stopped and taken away.
pub(crate) fn an_alarm_opens_the_clocks(machine: &Machine, port: u16, key: &Path) {
    let clocks = atomos_peer::unit::app_unit(atomos_config::schema::desktop::CLOCKS);
    let state = |what: &str| {
        as_ada(
            port,
            key,
            &format!("systemctl --user is-active '{clocks}' || true"),
            what,
        )
        .trim()
        .to_owned()
    };
    assert_eq!(
        state("the Clocks' state"),
        "inactive",
        "the Clocks are not closed"
    );
    let empty = settled(machine, "no app on the screen");
    assert!(
        empty.share_of(BACKGROUND, 2) > 0.99,
        "a window is on the screen"
    );
    let id = "a1a2a3a4a5a6a7a8a9aaabacadaeafb0";
    let at = as_ada(port, key, "date -d '+2 min' '+%-H %-M'", "the time read");
    let (hour, minute) = at
        .trim()
        .split_once(' ')
        .unwrap_or_else(|| panic!("an hour and a minute: {at}"));
    as_ada(
        port,
        key,
        &format!(
            "{CALL} SetAlarm 'a{{sv}}' 9 id s {id} name s Tea hour x {hour} minute x {minute} \
             days ax 7 1 2 3 4 5 6 7 state s ready snooze-minutes x 5 ring-minutes x 5 \
             sound s beep-beep"
        ),
        "the alarm could not be set",
    );
    println!("the alarm rings at {hour}:{minute:0>2}");
    let deadline = Instant::now() + Timeout::Boot.duration();
    while state("the Clocks' state") != "active" {
        assert!(
            Instant::now() < deadline,
            "the Clocks were not opened for the ringing alarm:\n{}",
            as_ada(
                port,
                key,
                "journalctl --user -b -q --no-pager -u atomos-clocks-alarms.service || true",
                "the alarm service's journal",
            )
        );
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): the Clocks started for the ringing alarm, their unit's state asked over ssh every two seconds; the event it should wait on instead: the unit's start as ada's service manager says it, the JobRemoved signal for it on her session bus, watched by one `busctl --user monitor` over a single ssh session"
        )]
        std::thread::sleep(Duration::from_secs(2));
    }
    let alarms = as_ada(port, key, &format!("{CALL} Get"), "the alarms read");
    assert!(
        alarms.contains("\"ringing\""),
        "opened, and the alarm not ringing: {alarms}"
    );
    let opened = loop {
        let shown = settled(machine, "the Clocks");
        if shown.share_of(BACKGROUND, 2) < 0.95 {
            break shown;
        }
        assert!(
            Instant::now() < deadline,
            "the Clocks drew no window\n{}",
            tail(&plain(&machine.said()))
        );
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): the Clocks' window drawn, the screen settled again every second until it is not the background; the event it should wait on instead: the display's updates as QEMU sends them -- the framebuffer updates a VNC client of the machine's display is told -- each picture checked as it comes"
        )]
        std::thread::sleep(Duration::from_secs(1));
    };
    println!(
        "the Clocks opened for the ringing alarm: {:.3} of the screen the background",
        opened.share_of(BACKGROUND, 2)
    );
    as_ada(
        port,
        key,
        &format!(
            "{CALL} StopAlarm s {id} && {CALL} RemoveAlarm s {id} && systemctl --user stop '{clocks}'"
        ),
        "the alarm could not be stopped",
    );
}

/// A file opened from Files in its app by D-Bus activation (decisions 0238
/// and 0239): with Files and the Text Editor closed, and a loader variable
/// set in `ada`'s service manager's environment, Files is asked by its own
/// name to show a folder that holds a text file alone, and started by the
/// bus; in its window -- its view given the keyboard as the folder loads --
/// the file is selected and opened, `Ctrl+A` and `Ctrl+O`, as a person
/// opens it, each step held to its reference picture. Files calls the Text
/// Editor's `org.freedesktop.Application.Open`; the bus starts the Text
/// Editor by its own unit, as its file of the session bus names it -- the
/// name's owner runs in that unit, without the loader's variable -- within
/// the 25 s a launcher waits, and the Text Editor shows the file: its
/// session names it, and its window is held to its reference picture.
pub(crate) fn a_file_opened_in_files_opens_in_its_app(machine: &Machine, port: u16, key: &Path) {
    const EDITOR: &str = "de.ts13.atomos.TextEditor";
    const FILES: &str = "de.ts13.atomos.Files";
    let editor = atomos_peer::unit::app_unit(EDITOR);
    let files = atomos_peer::unit::app_unit(FILES);
    let uri = "file:///home/ada/Opened/note.txt";
    // Every app stopped, so that the screen shows Files and the Text
    // Editor alone. A library no unit of an app may be made to load: the
    // loader's variables are unset in every app's unit (decision 0239).
    every_app_stopped(machine, port, key);
    as_ada(
        port,
        key,
        "mkdir -p ~/Opened && printf 'Opened from Files\\n' > ~/Opened/note.txt && \
         systemctl --user set-environment LD_PRELOAD=/nonexistent/preloaded.so",
        "the note could not be written",
    );
    let state = as_ada(
        port,
        key,
        &format!("systemctl --user is-active '{editor}' '{files}' || true"),
        "the apps' state",
    );
    assert_eq!(
        state.lines().collect::<Vec<_>>(),
        ["inactive", "inactive"],
        "Files and the Text Editor are not closed"
    );
    // Files, asked by its name to show the folder, started by the bus.
    as_ada(
        port,
        key,
        &format!(
            "busctl --user --timeout={} call {FILES} {} org.freedesktop.Application Open \
             'asa{{sv}}' 1 file:///home/ada/Opened 0",
            Timeout::Start.duration().as_secs(),
            atomos_activation::object_path(FILES)
        ),
        "Files was not asked to show the folder",
    );
    held_to_reference(machine, "files-folder", &[]);
    // The file selected and opened in Files's window, as a person does.
    held_to_reference(machine, "files-selected", &["ctrl", "a"]);
    let asked = Instant::now();
    machine
        .press_together(&["ctrl", "o"])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    as_ada_until(
        port,
        key,
        &format!("systemctl --user is-active '{editor}' || true"),
        "Files started no Text Editor",
        |state| state.trim() == "active",
    );
    let answered = asked.elapsed();
    println!(
        "Files opened the note in the Text Editor in {:.1} s, the bus starting it",
        answered.as_secs_f64()
    );
    // A launcher waits GDBus's default 25 s for the answer (decision 0239).
    assert!(
        answered < Duration::from_secs(25),
        "Files would have given up on the Text Editor"
    );
    ran_in_its_unit(port, key, EDITOR, &editor);
    let session = format!("~/.local/share/{EDITOR}/session.json");
    as_ada_until(
        port,
        key,
        &format!("cat {session} 2>/dev/null || true"),
        "the Text Editor's session does not name the note",
        |kept| kept.contains(uri),
    );
    held_to_reference(machine, "text-editor-opened", &[]);
    as_ada(
        port,
        key,
        &format!(
            "systemctl --user unset-environment LD_PRELOAD && \
             systemctl --user stop '{editor}' '{files}'"
        ),
        "the apps could not be stopped",
    );
    let _ = settled(machine, "the apps gone");
}

/// An action an app offers on files, chosen in Files's context menu
/// (decision 0329): with Files and the Console closed, Files is asked by
/// its own name to show a folder that holds a folder alone, and started by
/// the bus; in its window the folder is selected, `Ctrl+A`, and its context
/// menu opened, `Shift+F10`, which offers the Console's "Open in Console"
/// from the Console's installed desktop entry -- the menu held to its
/// reference picture -- and the action chosen with the keys, `Down` and
/// `Return`, as a person chooses it. Files hands the folder to the
/// Console's own action; the bus starts the Console by its own unit, which
/// owns its name -- without the loader's variable set in `ada`'s service
/// manager's environment -- within the 25 s a launcher waits. The
/// Console's window is held to no picture: its shell does not start in
/// the image before M22.24, and a picture would hold that state.
pub(crate) fn a_folder_s_action_opens_it_in_the_console(machine: &Machine, port: u16, key: &Path) {
    const CONSOLE: &str = "de.ts13.atomos.Console";
    const FILES: &str = "de.ts13.atomos.Files";
    let console = format!("app-{CONSOLE}.service");
    let files = format!("app-{FILES}.service");
    every_app_stopped(machine, port, key);
    as_ada(
        port,
        key,
        "mkdir -p ~/Acted/inside && \
         systemctl --user set-environment LD_PRELOAD=/nonexistent/preloaded.so",
        "the folder could not be made",
    );
    as_ada(
        port,
        key,
        &format!(
            "busctl --user --timeout={} call {FILES} {} org.freedesktop.Application Open \
             'asa{{sv}}' 1 file:///home/ada/Acted 0",
            Timeout::Start.duration().as_secs(),
            atomos_activation::object_path(FILES)
        ),
        "Files was not asked to show the folder",
    );
    held_to_reference(machine, "files-acted-folder", &[]);
    held_to_reference(machine, "files-acted-selected", &["ctrl", "a"]);
    machine
        .press_together(&["shift", "f10"])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    held_to_reference(machine, "files-actions-menu", &[]);
    let asked = Instant::now();
    for step in [["down"], ["ret"]] {
        machine
            .press_together(&step)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }
    as_ada_until(
        port,
        key,
        &format!("systemctl --user is-active {console} || true"),
        "Files started no Console",
        |state| state.trim() == "active",
    );
    let answered = asked.elapsed();
    println!(
        "Files opened the folder in the Console in {:.1} s, the bus starting it",
        answered.as_secs_f64()
    );
    assert!(
        answered < Duration::from_secs(25),
        "Files would have given up on the Console"
    );
    ran_in_its_unit(port, key, CONSOLE, &console);
    as_ada(
        port,
        key,
        &format!(
            "systemctl --user unset-environment LD_PRELOAD && \
             systemctl --user stop {console} {files}"
        ),
        "the apps could not be stopped",
    );
    let _ = settled(machine, "the apps gone");
}

/// That the name `name` is owned from the app's own unit `unit`, as its
/// file of the session bus has the bus start it, and that the loader's
/// variable the step set in the service manager's environment is not in
/// the app's (decision 0239's baseline).
fn ran_in_its_unit(port: u16, key: &Path, name: &str, unit: &str) {
    let owner = as_ada(
        port,
        key,
        &format!("busctl --user status {name}"),
        "the owner of the name",
    );
    assert!(
        owner.lines().any(|line| line == format!("UserUnit={unit}")),
        "the name is not owned from its unit:\n{owner}"
    );
    // The manager's environment holds the variable, and the app's, read
    // from its process, does not.
    let environment = as_ada(
        port,
        key,
        &format!(
            "pid=$(systemctl --user show -P MainPID '{unit}') && [ \"$pid\" -gt 0 ] && \
             systemctl --user show-environment | grep -c '^LD_PRELOAD=' && \
             {{ tr '\\0' '\\n' < /proc/$pid/environ | grep -c '^LD_PRELOAD=' || true; }}"
        ),
        "the app's environment",
    );
    assert_eq!(
        environment.lines().collect::<Vec<_>>(),
        ["1", "0"],
        "the manager's LD_PRELOAD reached the app"
    );
    told_by_its_unit(port, key, name, unit);
}

/// The app's process is the app `name` where a service tells an app by
/// its unit -- the portal, through `atomos-peer` (decision 0227): the
/// image's unit `unit`, read from the process's control group, has the
/// form `atomos_peer::unit` reads as that app's own (decision 0239).
fn told_by_its_unit(port: u16, key: &Path, name: &str, unit: &str) {
    let group = as_ada(
        port,
        key,
        &format!("id -u && cat /proc/$(systemctl --user show -P MainPID '{unit}')/cgroup"),
        "the app's control group",
    );
    let (uid, text) = group
        .split_once('\n')
        .unwrap_or_else(|| panic!("no control group:\n{group}"));
    let uid: u32 = uid
        .trim()
        .parse()
        .unwrap_or_else(|error| panic!("{uid}: {}", atomos_error::said(&error)));
    let placement = atomos_peer::unit::read(text, uid);
    assert!(
        matches!(&placement, Ok(Some(placed)) if placed.app() == name.parse().map(Some)),
        "{placement:?} of {text}"
    );
}

/// The app ID Chromium names the scope it moves itself into by
/// (`app-org.chromium.Chromium-<pid>.scope`, Chromium's
/// `components/dbus/xdg/systemd.cc`).
const CHROMIUM_APP: &str = "org.chromium.Chromium";

/// Every process of Chromium's where it runs, as `ada`'s manager places
/// them: a line per process -- the unit, the process and its group file's
/// unified line -- of Chromium's unit and of every scope of Chromium's own,
/// the groups a delegated scope makes below it included.
const CHROMIUM_PLACES: &str = "for name in $(systemctl --user list-units --all --plain \
     --no-legend 'app-org.chromium.Chromium*' | cut -d' ' -f1); do \
     group=$(systemctl --user show -P ControlGroup \"$name\"); \
     for pid in $(cat \"/sys/fs/cgroup$group/cgroup.procs\" \"/sys/fs/cgroup$group\"/*/cgroup.procs \
     2>/dev/null); do \
     printf '%s %s %s\\n' \"$name\" \"$pid\" \"$(grep '^0::' /proc/$pid/cgroup)\"; \
     done; done";

/// The lines of [`CHROMIUM_PLACES`]'s readout that name a process and its
/// group: a process that ended between the two reads names none.
fn chromium_s_processes(readout: &str) -> Vec<(&str, &str)> {
    readout
        .lines()
        .filter_map(|line| {
            let mut parts = line.splitn(3, ' ');
            let unit = parts.next()?;
            let group = parts.nth(1).filter(|group| group.starts_with("0::/"))?;
            Some((unit, group))
        })
        .collect()
}

/// Verifies: R22.35. Technique: scenario. Oracle: observation -- the
/// kernel's `/proc/<pid>/cgroup` of each of Chromium's processes, read
/// back through `atomos_peer::unit`.
///
/// Chromium started as an app in the apps' slice, by the unit the one
/// writer names for its app ID, keeps that app's identity where it moves
/// itself: where a person's manager answers on the bus, Chromium asks it
/// for a scope of its own and moves its browser process there (the
/// initstudy's finding, read in Chromium's `components/dbus/xdg/systemd.cc`),
/// which the step waits for; and every process of it, read from the
/// kernel's group file, is the app `org.chromium.Chromium` to the reader
/// every service tells an app by (decision 0227 amended 2026-12-23). What
/// it found is printed: each unit, process and group.
pub(crate) fn chromium_keeps_its_app_identity(port: u16, key: &Path) {
    let unit = atomos_peer::unit::app_unit(CHROMIUM_APP);
    as_ada(
        port,
        key,
        &format!(
            "rm -rf /tmp/chromium-identity && systemd-run --user --quiet --unit='{unit}' \
             --slice=app.slice /usr/lib/chromium/chromium --headless=new --no-first-run \
             --user-data-dir=/tmp/chromium-identity about:blank"
        ),
        "Chromium could not be started",
    );
    // Moved into its scope, its zygote and a renderer beside it: settled.
    let placed = as_ada_until(
        port,
        key,
        &format!("id -u && {CHROMIUM_PLACES}"),
        "Chromium in a scope of its own, with its zygote and a renderer",
        |said| {
            let processes = chromium_s_processes(said);
            processes.len() >= 3
                && processes.iter().any(|(unit, _)| {
                    unit.rsplit_once('.')
                        .is_some_and(|(_, kind)| kind == "scope")
                })
        },
    );
    println!("Chromium's processes, where they run:\n{placed}");
    let (uid, readout) = placed
        .split_once('\n')
        .unwrap_or_else(|| panic!("no processes:\n{placed}"));
    let uid: u32 = uid
        .trim()
        .parse()
        .unwrap_or_else(|error| panic!("{uid}: {}", atomos_error::said(&error)));
    let app: Result<Option<atomos_peer::unit::AppId>, _> = CHROMIUM_APP.parse().map(Some);
    for (unit, group) in chromium_s_processes(readout) {
        let placement = atomos_peer::unit::read(&format!("{group}\n"), uid);
        assert!(
            matches!(&placement, Ok(Some(placed)) if placed.app() == app),
            "{unit} {group}: {placement:?}"
        );
    }
    as_ada(
        port,
        key,
        &format!(
            "systemctl --user stop '{unit}' 'app-org.chromium.Chromium-*.scope' && \
             rm -rf /tmp/chromium-identity"
        ),
        "Chromium could not be stopped",
    );
}

/// What `script`, run as `ada` once a second, says once `done` holds of
/// it, within an answer's bound; the test failed as `what`, with the
/// journal's end, where it does not.
pub(crate) fn as_ada_until(
    port: u16,
    key: &Path,
    script: &str,
    what: &str,
    done: impl Fn(&str) -> bool,
) -> String {
    let deadline = Instant::now() + Timeout::Answer.duration();
    loop {
        let said = as_ada(port, key, script, what);
        if done(&said) {
            return said;
        }
        assert!(
            Instant::now() < deadline,
            "{what}: {said}\n{}",
            as_ada(
                port,
                key,
                "journalctl --user -b -q --no-pager -n 40 || true",
                "the journal"
            )
        );
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): ada's state asked over ssh every second; the event it should wait on instead: the journal's line of the state, watched on the serial console as said_times waits"
        )]
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// The screen, once still, held to the reference picture `name` of the
/// desktop's goldens; `keys`, where there are any, pressed together first.
/// Taken again, the keys pressed again, until the screen is held, within
/// the start of a program: a window takes the keyboard a moment after it
/// draws, and a key pressed before is lost; and a terminal's cursor
/// blinks until its blinking times out, so four still pictures a second
/// apart may all have caught it hidden. So `keys` are ones a second press
/// leaves as the first did: a page shown, everything selected.
fn held_to_reference(machine: &Machine, name: &str, keys: &[&str]) {
    let reference = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden/desktop")
        .join(format!("{name}.ppm.gz"));
    let deadline = Instant::now() + Timeout::Start.duration();
    loop {
        if !keys.is_empty() {
            machine
                .press_together(keys)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        }
        let shown = unmeasured(settled(machine, name), name);
        let kept = kept_picture(name, &shown);
        let held = atomos_testkit::screen::held_to(&shown, &reference, SLACK)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        println!("{name}: {held}");
        if held.holds() {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "{name} is drawn other than {}: {held}; {}",
            reference.display(),
            look_at(&kept)
        );
    }
}

/// `shown`, the picture `name`, with the part [`MEASURED`] names for it
/// painted black.
fn unmeasured(mut shown: Picture, name: &str) -> Picture {
    if let Some((_, [left, top, right, bottom])) =
        MEASURED.iter().find(|(measured, _)| *measured == name)
    {
        for row in *top..(*bottom).min(shown.height) {
            for column in *left..(*right).min(shown.width) {
                shown.pixels[row * shown.width + column] = [0, 0, 0];
            }
        }
    }
    shown
}

/// `picture`, what the screen showed of `what`, kept as `<what>.ppm` in
/// the directory the run's captures are kept in, to be looked at whatever
/// its reference says. Its file.
pub(crate) fn kept_picture(what: &str, picture: &Picture) -> PathBuf {
    let directory = Path::new(env!("CARGO_TARGET_TMPDIR")).join("qemu-capture");
    let file = directory.join(format!("{what}.ppm"));
    std::fs::create_dir_all(&directory)
        .and_then(|()| std::fs::write(&file, picture.ppm()))
        .unwrap_or_else(|error| {
            panic!(
                "{} could not be kept: {}",
                file.display(),
                atomos_error::said(&error)
            )
        });
    file
}

/// What a picture held to its reference and found other is to be done
/// with: looked at where it is kept, and blessed where its change is meant.
pub(crate) fn look_at(kept: &Path) -> String {
    format!(
        "look at the picture drawn, kept at {}, and where the change is meant, write it as \
         the reference with ATOMOS_BLESS=1",
        kept.display()
    )
}

/// The screen's size, as the compositor serves it ([`SERVING`]).
pub(crate) const SCREEN: (u32, u32) = (1280, 800);

/// Where the pointer rests between steps: the screen's lower right corner,
/// off every window a step draws and compares.
pub(crate) const PARKED: (u32, u32) = (1220, 760);

/// The compositor's bound on a ping's answer: `atomos_compositor::desktop`'s
/// `ANSWER_BOUND_US`, Mutter's `check-alive-timeout`.
const ANSWER_BOUND: Duration = Duration::from_secs(5);

/// What the compositor says of an app that did not answer its ping.
const NOT_RESPONDING: &str = "did not answer a ping within 5000 ms: shown as not responding";

/// What the compositor says of one that answers again after the bound.
const ANSWERS_AGAIN: &str = "answers again, ";

/// The Calculator alone on the screen, its window with the focus, frozen
/// -- its control group's freezer holding every process of the person's
/// apps, as a main loop that hangs holds an app -- and a key pressed to it
/// (R22.5; roadmap M22.283): the compositor asks it at the press, says it
/// does not respond once the bound passed and never before, and darkens
/// its window by a third of black, nothing else on the screen changing;
/// thawed, the app answers the ping still out, and with no new input it is
/// said to answer again and drawn as it was. Then it is stopped, and the
/// screen is the background again. The image carries no shell yet (D-37),
/// so the close dialog over the window is the window tests'
/// (`atomos-shell`) and the compositor's (`tests/liveness.rs`).
pub(crate) fn a_frozen_app_is_shown_as_not_responding(
    machine: &Machine,
    port: u16,
    key: &Path,
    root: &Path,
) {
    let empty = every_app_stopped(machine, port, key);
    let calculator = "app-de.ts13.atomos.Calculator.service";
    as_ada(
        port,
        key,
        &format!("systemctl --user start {calculator}"),
        "the Calculator could not be started",
    );
    let deadline = Instant::now() + Timeout::Boot.duration();
    let before = loop {
        let shown = settled(machine, "the Calculator");
        if shown != empty {
            break shown;
        }
        // Each look the screen held still for its while (`settled`): no
        // pause of its own between two.
        assert!(
            Instant::now() < deadline,
            "the Calculator drew no window\n{}",
            tail(&plain(&machine.said()))
        );
    };
    let said_before = lines_saying(machine, NOT_RESPONDING);
    let answered_before = lines_saying(machine, ANSWERS_AGAIN);
    freeze_apps(port, root, true);
    let pressed = Instant::now();
    machine
        .press(&["shift"])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    // Waited for on the console as the line comes.
    let said = machine.waiting_for(Timeout::Answer.duration(), |said| {
        counted_saying(said, NOT_RESPONDING) > said_before
    });
    assert!(
        counted_saying(&said, NOT_RESPONDING) > said_before,
        "the frozen app was not said to be not responding\n{}",
        tail(&plain(&said))
    );
    let noticed = pressed.elapsed();
    println!("the frozen app noticed {noticed:?} after the key");
    assert!(noticed >= ANSWER_BOUND, "noticed after {noticed:?}");
    assert!(apps_frozen(port, root), "the apps were not frozen");
    assert_eq!(lines_saying(machine, NOT_RESPONDING), said_before + 1);
    let darkened = settled(machine, "the frozen app darkened");
    let changed: Vec<(&[u8; 3], &[u8; 3])> = before
        .pixels
        .iter()
        .zip(&darkened.pixels)
        .filter(|(was, now)| {
            was.iter()
                .zip(now.iter())
                .any(|(was, now)| was.abs_diff(*now) > 2)
        })
        .collect();
    // A third of black over a pixel leaves seven tenths of each channel.
    let dimmed =
        |was: u8, now: u8| (u16::from(was) * 7 / 10).abs_diff(u16::from(now)) <= u16::from(SLACK);
    let other = changed
        .iter()
        .filter(|(was, now)| {
            !was.iter()
                .zip(now.iter())
                .all(|(was, now)| dimmed(*was, *now))
        })
        .count();
    println!(
        "the frozen app's window: {} pixels darkened by a third, {other} changed otherwise",
        changed.len() - other
    );
    assert!(
        changed.len() > 10_000,
        "only {} pixels changed",
        changed.len()
    );
    assert_eq!(
        other, 0,
        "the screen changed other than by a window darkened"
    );
    freeze_apps(port, root, false);
    let said = machine.waiting_for(Timeout::Answer.duration(), |said| {
        counted_saying(said, ANSWERS_AGAIN) > answered_before
    });
    assert!(
        counted_saying(&said, ANSWERS_AGAIN) > answered_before,
        "the thawed app was not said to answer again\n{}",
        tail(&plain(&said))
    );
    assert!(!apps_frozen(port, root), "the apps were not thawed");
    let thawed = settled(machine, "the thawed app");
    assert_eq!(
        thawed.differing(&before, SLACK),
        Some(0),
        "the app is not drawn as it was before it froze"
    );
    let _empty = every_app_stopped(machine, port, key);
}

/// The lines of `said`, the console's words, that are ended, as
/// [`plain`] text: a line not ended yet left out.
pub(crate) fn whole_lines(said: &str) -> String {
    plain(&said[..said.rfind('\n').map_or(0, |end| end + 1)])
}

/// How many whole lines the machine's console said that hold `what`.
fn lines_saying(machine: &Machine, what: &str) -> usize {
    counted_saying(&machine.said(), what)
}

/// How many whole lines of `said`, the console's words, say `what`: a line
/// not ended yet is counted once it is.
fn counted_saying(said: &str, what: &str) -> usize {
    whole_lines(said)
        .lines()
        .filter(|line| line.contains(what))
        .count()
}

/// The person's apps' control group: `app.slice` of her service manager.
const APPS_GROUP: &str =
    "/sys/fs/cgroup/user.slice/user-$(id -u ada).slice/user@$(id -u ada).service/app.slice";

/// The person's apps frozen or thawed by their control group's freezer, as
/// root. The kernel freezes them a moment later; [`apps_frozen`] reads
/// whether it has.
fn freeze_apps(port: u16, root: &Path, frozen: bool) {
    let (ran, said) = logged_in_as(
        "root",
        port,
        root,
        &format!("echo {} > \"{APPS_GROUP}/cgroup.freeze\"", u8::from(frozen)),
    );
    assert!(ran, "the apps' freezer was not set ({frozen}): {said}");
}

/// Whether the kernel says the person's apps are frozen
/// (`cgroup.events`).
fn apps_frozen(port: u16, root: &Path) -> bool {
    let (ran, said) = logged_in_as(
        "root",
        port,
        root,
        &format!("grep '^frozen ' \"{APPS_GROUP}/cgroup.events\""),
    );
    assert!(ran, "the apps' freezer was not read: {said}");
    said.lines().any(|line| line == "frozen 1")
}

/// An app as [`two_apps_arranged`] places it: started, then dragged by its
/// header bar from `from` to `to` on the screen.
struct Arranged {
    /// Its application identifier, the name of its unit.
    identifier: &'static str,
    /// Where its header bar is taken.
    from: (u32, u32),
    /// Where it is let go.
    to: (u32, u32),
}

/// Two apps as a person arranges them by their header bars, which the
/// website shows (roadmap M14.48): the Clocks on their Alarms page moved
/// left, the Calculator moved right and down over the Clocks' corner with
/// 6 x 7 worked out in it, the pointer let rest on the background. The
/// compositor moves a window by its header bar, stacks the one used last
/// above the other with its shadow, and draws both where they were left;
/// the screen is held to its reference picture -- the one picture of the
/// desktop the site shows, so that it is never other than what the machine
/// draws. Every app is stopped first ([`every_app_stopped`]), whatever the
/// claims before left open. Answers the screen so held.
fn two_apps_arranged(machine: &Machine, port: u16, key: &Path) -> Picture {
    let mut before = every_app_stopped(machine, port, key);
    // Each app started, drawn, then dragged by an empty part of its header
    // bar -- the Clocks' between its + button and its tabs, the
    // Calculator's between its back button and its mode -- by as much as
    // `to` is from `from`.
    let apps = [
        Arranged {
            identifier: "de.ts13.atomos.Clocks",
            from: (320, 78),
            to: (200, 78),
        },
        Arranged {
            identifier: "de.ts13.atomos.Calculator",
            from: (540, 236),
            to: (916, 276),
        },
    ];
    for Arranged {
        identifier,
        from,
        to,
    } in apps
    {
        as_ada(
            port,
            key,
            &format!(
                "systemctl --user start '{}'",
                atomos_peer::unit::app_unit(identifier)
            ),
            &format!("{identifier} could not be started"),
        );
        let deadline = Instant::now() + Timeout::Boot.duration();
        let drawn = loop {
            let shown = settled(machine, identifier);
            if shown != before {
                break shown;
            }
            assert!(
                Instant::now() < deadline,
                "{identifier} drew no window\n{}",
                tail(&plain(&machine.said()))
            );
            #[expect(
                clippy::disallowed_methods,
                reason = "debt (ci/pauses.tsv): an app's window drawn, the screen settled again every second until it differs from the one before; the event it should wait on instead: the display's updates as QEMU sends them -- the framebuffer updates a VNC client of the machine's display is told -- each picture checked as it comes"
            )]
            std::thread::sleep(Duration::from_secs(1));
        };
        // QMP takes one client at a time: asked anew for each, as each
        // picture of the screen is.
        atomos_testkit::screen::drag(&mut machine.monitor().expect("QMP"), from, to, SCREEN)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let moved = settled(machine, identifier);
        // Compared by count, so that a failure names no million pixels.
        assert_ne!(
            moved.differing(&drawn, 0),
            Some(0),
            "{identifier} did not move when dragged"
        );
        before = moved;
    }
    machine
        .press(&["6", "kp_multiply", "7", "kp_enter"])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    atomos_testkit::screen::point(&mut machine.monitor().expect("QMP"), PARKED, SCREEN)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let arranged = settled(machine, "the two apps");
    let reference = Path::new(env!("CARGO_MANIFEST_DIR")).join(ARRANGED);
    let kept = kept_picture("arranged", &arranged);
    let held = atomos_testkit::screen::held_to(&arranged, &reference, SLACK)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    println!("the two apps arranged: {held}");
    assert!(
        held.holds(),
        "the two apps arranged are drawn other than {}: {held}; {}",
        reference.display(),
        look_at(&kept)
    );
    arranged
}

/// The longest the overview may take from Super to resting wholly open on
/// a build VM's software rasteriser, its passage of 200 ms drawn at the
/// two or three frames that rasteriser manages in that time. It bounds the
/// time to rest; it does not reproduce the stall the passage had before
/// block shellpolish (porting record D-34), which the window test
/// `the_overview_s_passage_runs_to_its_end_with_nothing_else_to_wake_the_session`
/// shows: here other clients' commits may wake the compositor as well.
const OVERVIEW_WITHIN: Duration = Duration::from_secs(5);

/// The least share of the screen a window lifted under the pointer takes
/// from the workspace's background round it: grown by 5 pixels each side
/// at its longer side, a slot of some 360 by 300 pixels covers about 6,000
/// pixels more of the 1,024,000 at 1280x800, where its close button alone,
/// three quarters of its disc of 38 pixels outside the window's corner,
/// covers about 850.
const LIFTED_SHARE: f64 = 0.002;

/// The screen, taken as often as QEMU answers, from `since` until it shows
/// what `done` looks for or `within` passed: answers each picture's time
/// after `since` with the share of it changed from `from`, and whether it
/// got there.
fn watched(
    machine: &Machine,
    from: &Picture,
    since: Instant,
    within: Duration,
    done: impl Fn(&Picture) -> bool,
) -> (Vec<(Duration, f64)>, bool) {
    let mut taken = Vec::new();
    while since.elapsed() < within {
        let now = machine
            .screen()
            .unwrap_or_else(|error| panic!("the screen: {}", atomos_error::said(&error)));
        let changed = now.differing(from, 2).unwrap_or(now.pixels.len());
        #[expect(
            clippy::cast_precision_loss,
            reason = "a count of a screen's pixels, far below 2^52"
        )]
        let share = changed as f64 / now.pixels.len().max(1) as f64;
        taken.push((since.elapsed(), share));
        if done(&now) {
            return (taken, true);
        }
    }
    (taken, false)
}

/// Each picture of [`watched`] as its time in milliseconds and the share
/// of the screen changed, for the test's output: the passage's first
/// frame, its course and its end as the monitor saw them.
fn course(taken: &[(Duration, f64)]) -> String {
    taken
        .iter()
        .map(|(at, share)| format!("{}ms:{share:.3}", at.as_millis()))
        .collect::<Vec<_>>()
        .join(" ")
}

/// The activities overview and the window switcher as a person meets them,
/// on two windows of the claim's own: it arranges them first
/// ([`two_apps_arranged`], held to its reference picture), so that they
/// are on the screen, as the overview's places and the pointer's are
/// measured for, whatever the claims before it left open. Super alone
/// opens the overview, which comes to rest wholly open with no other input
/// to drive it (the owner's "nothing happens, then the overview appears",
/// 2026-12-22); the pointer on a window highlights it: it grows, with no
/// outline (the owner, 2026-12-23 07:42);
/// Escape leaves; Alt held, Tab steps through the applications and letting
/// Alt go raises and focuses the one chosen ([`the_switcher`]). Switched
/// back and the pointer returned, the screen is the one it found.
///
/// The monitor's pictures are taken some 40 ms apart and the key's press
/// is QEMU's `sendkey`, held 100 ms before it is let go, which opens the
/// overview: the course printed shows when the passage began and ended as
/// the monitor saw it, not each frame -- frame timing is the window tests'
/// and M22.31's.
pub(crate) fn the_overview_and_the_switcher(machine: &Machine, port: u16, key: &Path) {
    let desktop = two_apps_arranged(machine, port, key);
    assert!(
        desktop.share_of(BACKDROP, 2) < 0.01,
        "the overview is not open yet"
    );
    let pressed = Instant::now();
    machine
        .press(&["meta_l"])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    // Wholly open, the overview's own colour covers the output round its
    // workspace: a fifth of it and more at 1280x800.
    let (taken, open) = watched(machine, &desktop, pressed, OVERVIEW_WITHIN, |now| {
        now.share_of(BACKDROP, 2) > 0.15
    });
    println!(
        "the overview, Super pressed to wholly open, each picture: {}",
        course(&taken)
    );
    assert!(
        open,
        "the overview did not come to rest open within {OVERVIEW_WITHIN:?}\n{}",
        tail(&plain(&machine.said()))
    );
    let overview = settled(machine, "the overview");
    assert!(overview.share_of(BACKDROP, 2) > 0.15);
    // The pointer on the left half of the workspace: on the first window,
    // which lifts -- grows by 5 pixels each side at its longer side -- with
    // its close button on its top right corner, and no outline.
    atomos_testkit::screen::point(&mut machine.monitor().expect("QMP"), (358, 400), SCREEN)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let highlighted = settled(machine, "the window under the pointer");
    let (unlit, lit) = (
        overview.share_of(BACKGROUND, 2),
        highlighted.share_of(BACKGROUND, 2),
    );
    println!(
        "the workspace's background: {unlit:.4} of the overview, {lit:.4} with a window \
         highlighted"
    );
    assert!(
        unlit - lit > LIFTED_SHARE,
        "no window grew under the pointer: {unlit} of the screen the workspace's background \
         before, {lit} after"
    );
    machine
        .press(&["esc"])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let left = settled(machine, "the overview left");
    assert!(
        left.share_of(BACKDROP, 2) < 0.01,
        "the overview was not left"
    );
    the_switcher(machine, &left);
    // The pointer back where [`two_apps_arranged`] left it: the screen is
    // the one the claim arranged, for the overview and the switcher leave
    // nothing behind them.
    atomos_testkit::screen::point(&mut machine.monitor().expect("QMP"), PARKED, SCREEN)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let found = settled(machine, "the pointer back");
    assert_eq!(
        found.differing(&desktop, 2),
        Some(0),
        "the overview and the switcher left the screen other than they found it"
    );
}

/// The switcher on the desktop the overview left, `left`, the Calculator
/// above the Clocks and focused: Alt held, Tab steps through the
/// applications in the order they were last used, Shift+Tab is a step as
/// well, and letting Alt go raises and focuses the application chosen --
/// each switch proven by the screen it leaves: the Calculator's is `left`
/// to the pixel, the Clocks' is held to its reference picture
/// ([`SWITCHED`]). With two applications a step back lands where a step
/// on does: which way Shift+Tab steps is proven by the compositor's own
/// tests (`the_switcher_goes_back_with_shift_and_the_arrows_and_ends_by_escape_return_or_space`).
/// No list shows while Alt is held until the image runs the shell's
/// switcher component (roadmap M22.152): the list is the component's to
/// draw, and the compositor draws none of its own.
fn the_switcher(machine: &Machine, left: &Picture) {
    let reference = Path::new(env!("CARGO_MANIFEST_DIR")).join(SWITCHED);
    // Two steps on from the Calculator: to the Clocks, then round the end
    // of the two applications back to the Calculator, which stays above
    // and focused. A switch that did nothing would leave the same screen:
    // the step to the Clocks below tells the two apart.
    let round = switched_by(machine, &[Step::On, Step::On], "round the applications");
    assert_eq!(
        round.differing(left, 2),
        Some(0),
        "two steps on with Alt held did not come round to the Calculator: the screen is not \
         the one before the switch"
    );
    // One step: the Clocks, the application used before, raised over the
    // Calculator's corner and focused, the Calculator behind it.
    let clocks = switched_by(machine, &[Step::On], "the switch to the Clocks");
    let changed = clocks.differing(left, 2).unwrap_or(usize::MAX);
    println!("the switch to the Clocks: {changed} pixels changed");
    assert!(
        changed > 1000,
        "letting Alt go raised and focused no other app: {changed} pixels changed"
    );
    let kept = kept_picture("switched", &clocks);
    let held = atomos_testkit::screen::held_to(&clocks, &reference, SLACK)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    println!("the Clocks switched to: {held}");
    assert!(
        held.holds(),
        "the switch to the Clocks drew other than {}: {held}; {}",
        reference.display(),
        look_at(&kept)
    );
    // The Clocks now used last: a step on chooses the Calculator, a step
    // back the Clocks again, which stays above and focused.
    let back_again = switched_by(machine, &[Step::On, Step::Back], "a step on and one back");
    assert_eq!(
        back_again.differing(&clocks, 2),
        Some(0),
        "a step on and one back with Alt held did not stay on the Clocks: the screen is not \
         the one the switch to the Clocks left"
    );
    // One step: the Calculator raised and focused again, nothing else
    // moved.
    let back = switched_by(machine, &[Step::On], "the switch back");
    assert_eq!(
        back.differing(left, 2),
        Some(0),
        "switched back, the screen is not the one before the switch"
    );
}

/// A step of the switcher while Alt is held.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    /// Tab: the next application.
    On,
    /// Shift+Tab: the one before.
    Back,
}

/// Alt held, each of `steps` pressed and let go in turn, then Alt let go;
/// answers the screen settled after it, `what` naming it. Every key goes
/// over one connection to the monitor by QMP's `input-send-event`, which
/// QEMU hands the guest at once and in order: `send-key` queues each
/// release behind its hold time, and Alt's release, sent at once, would
/// overtake the steps still queued.
fn switched_by(machine: &Machine, steps: &[Step], what: &str) -> Picture {
    let mut qmp = machine.monitor().expect("QMP");
    let mut key = |name: &str, down: bool| {
        atomos_testkit::screen::hold(&mut qmp, name, down)
            .unwrap_or_else(|error| panic!("{what}: {}", atomos_error::said(&error)));
    };
    key("alt", true);
    for &step in steps {
        let shifted = step == Step::Back;
        if shifted {
            key("shift", true);
        }
        key("tab", true);
        key("tab", false);
        if shifted {
            key("shift", false);
        }
    }
    key("alt", false);
    drop(qmp);
    settled(machine, what)
}

/// The reference picture of the switch to the Clocks in [`the_switcher`]:
/// the two apps [`two_apps_arranged`] arranged, the Clocks raised over the
/// Calculator's corner and focused -- its header bar drawn active, the
/// Calculator's in its backdrop state, so that the picture holds the focus
/// as well as the order.
const SWITCHED: &str = "tests/golden/desktop/switched.ppm.gz";

/// The reference picture of [`two_apps_arranged`], from the crate: the
/// picture of the atomos Desktop the website shows (`site/site.yaml`).
const ARRANGED: &str = "tests/golden/desktop/arranged.ppm.gz";

/// Verifies: R22.35. Technique: example. Oracle: the shell itself --
/// each name `words` gives a command line reaches the program as the one
/// writer of an app's unit wrote it, its `\x2d` whole.
#[test]
fn a_unit_s_name_reaches_a_command_as_written() {
    let names = [
        atomos_peer::unit::app_unit("org.example.Sound-Recorder"),
        atomos_peer::unit::app_unit("org.gnome.Maps"),
    ];
    let said = atomos_testkit::run::command("sh")
        .args(["-c", &format!("printf '%s\\n' {}", quoted(&names))])
        .output()
        .unwrap();
    assert!(said.status.success(), "{said:?}");
    assert_eq!(
        String::from_utf8(said.stdout).unwrap(),
        "app-org.example.Sound\\x2dRecorder.service\napp-org.gnome.Maps.service\n"
    );
}

#[test]
fn a_change_of_a_setting_is_serialised_as_glib_serialises_it() {
    // GLib 2.84's own bytes of each `a{smv}` (`g_variant_get_data`), the
    // independent oracle: `{'/org/gnome/desktop/interface/cursor-blink':
    // <false>}`, the same with `true`, whose one byte differs, and
    // `{'/de/ts13/atomos/Clocks/panel': <'alarm'>}`.
    let caret = "/org/gnome/desktop/interface/cursor-blink";
    let mut caret_off = caret.as_bytes().to_vec();
    caret_off.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 98, 0, 42, 53]);
    assert_eq!(changeset(caret, Setting::Boolean(false)), caret_off);
    let mut caret_on = caret_off.clone();
    caret_on[48] = 1;
    assert_eq!(changeset(caret, Setting::Boolean(true)), caret_on);
    let panel = "/de/ts13/atomos/Clocks/panel";
    let mut alarms = panel.as_bytes().to_vec();
    alarms.extend_from_slice(&[0, 0, 0, 0, 97, 108, 97, 114, 109, 0, 0, 115, 0, 29, 42]);
    assert_eq!(changeset(panel, Setting::String("alarm")), alarms);
    let page = "/de/ts13/atomos/SystemMonitor/current-tab";
    let mut disks = page.as_bytes().to_vec();
    disks.extend_from_slice(&[
        0, 0, 0, 0, 0, 0, 0, 100, 105, 115, 107, 115, 0, 0, 115, 0, 42, 58,
    ]);
    assert_eq!(changeset(page, Setting::String("disks")), disks);
    // What the test sends is those bytes: the caret off, the Alarms page,
    // the File Systems.
    assert_eq!(
        FOR_THE_PICTURES.map(|(key, value)| changeset(key, value)),
        [caret_off, alarms, disks]
    );
}

#[test]
fn an_app_runs_for_the_compositor_that_serves_where_it_came_up_after_it_started() {
    // As the two managers say it: the compositor's process started at 5 s,
    // the Calculator came up after it, the Clocks before it (a compositor
    // before this one served them), the Files are still starting.
    let said = "ExecMainStartTimestampMonotonic=5000000\n\
                Id=app-de.ts13.atomos.Calculator.service\n\
                ActiveState=active\n\
                ActiveEnterTimestampMonotonic=5300000\n\
                \n\
                Id=app-de.ts13.atomos.Clocks.service\n\
                ActiveState=active\n\
                ActiveEnterTimestampMonotonic=4900000\n\
                \n\
                Id=app-de.ts13.atomos.Files.service\n\
                ActiveState=activating\n\
                ActiveEnterTimestampMonotonic=0\n";
    assert_eq!(
        came_up_after_the_compositor(said),
        ["app-de.ts13.atomos.Calculator.service"]
    );
    // Without the compositor's start, nothing is known to run for it.
    assert_eq!(
        came_up_after_the_compositor(
            &said.replace("ExecMainStartTimestampMonotonic=5000000\n", "")
        ),
        Vec::<&str>::new()
    );
}

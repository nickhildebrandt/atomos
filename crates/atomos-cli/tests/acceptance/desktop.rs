// SPDX-License-Identifier: Apache-2.0

//! A desktop machine as its person finds it (roadmap M12.1): started under
//! Secure Boot straight into the person's session, the compositor serving
//! on the machine's screen within a bound, and every app of the kit drawing
//! its window there -- each held, alone on the screen, to a reference
//! picture of the screen.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use atomos_qemu::machine;
use atomos_testkit::qemu::{Machine, asked, booted_from, card, described, plain};
use atomos_testkit::screen::Picture;
use atomos_testkit::timeout::Timeout;

use super::alarms::CALL;
use super::booted::tail;
use super::building::{built_with_its_desktop, enrolled_firmware, signing_keys, started_from};
use super::kept::with_ssh_forwarded;
use super::login::{BOUNDED_CONFIGURATION, EXAMPLE_KEY, logged_in};
use super::vm::{changed_in_its_project, looked_up_by_nobody};
use crate::common::fixtures::edited;

/// What the compositor shows where no window is: `#241f31`, the darkest
/// colour of GNOME's default background (`atomos_compositor::paint`).
pub(crate) const BACKGROUND: [u8; 3] = [0x24, 0x1f, 0x31];

/// The longest the compositor may take from the kernel's start to serving
/// on the machine's screen. Measured: 7.1 s on atomos-build5 (2026-12-21,
/// KVM, 2 processors and 3 GiB for the guest, Mesa's softpipe); the bound
/// is about four times that, for a build VM under the load of other
/// tests.
pub(crate) const SERVED_WITHIN: Duration = Duration::from_secs(30);

/// How far a channel of a pixel may be from the reference's and the pixel
/// still be the same: Mesa's software rasteriser rounds its antialiasing by
/// the processor's vector unit, which differs between the VMs the test runs
/// on; nothing a person sees differs by this much.
const SLACK: u8 = 8;

/// The machine: the bounded fixture -- `ada` a person with a key the test
/// makes, logged in to over SSH -- with a desktop session for her.
/// Answers the machine, booted, the port its SSH is forwarded to, and the
/// key.
pub(crate) fn a_desktop_machine(at: &Path) -> (Machine, u16, PathBuf) {
    a_desktop_machine_showing(at, machine::Display::Vga)
}

/// [`a_desktop_machine`], its screen on `display`.
pub(crate) fn a_desktop_machine_showing(
    at: &Path,
    display: machine::Display,
) -> (Machine, u16, PathBuf) {
    let key = at.join("key");
    let made = Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-C", "desktop@test", "-f"])
        .arg(&key)
        .status()
        .expect("ssh-keygen runs; the effect stage checks that it is installed");
    assert!(made.success(), "no key was made");
    let public = std::fs::read_to_string(at.join("key.pub")).expect("its public half");
    let configuration = changed_in_its_project(at, BOUNDED_CONFIGURATION, |fixture| {
        format!(
            "{}\ndesktop:\n  users: [ada]\n",
            edited(&fixture, EXAMPLE_KEY, public.trim())
        )
    });
    looked_up_by_nobody(at);
    signing_keys(&at.join("keys"));
    let disk = built_with_its_desktop(at, &configuration.display().to_string());
    let file = at.join("desktop.qcow2");
    std::fs::write(&file, &disk).expect("a writable disk file");
    let (machine, port) = with_ssh_forwarded(|network| {
        Machine::start(
            &enrolled_firmware(&at.join("keys"), at),
            at,
            &machine::Machine {
                disks: vec![booted_from(&started_from(at))],
                ports: vec![asked(at)],
                display,
                ..its_hardware(at, network)
            },
        )
    });
    (machine, port, key)
}

/// The machine's hardware, with no disk yet, its one card plugged into
/// `network`: memory and processors for the software rasteriser, a screen
/// for the compositor to serve on, and the card in the slot the bounded
/// fixture binds its `lan` to (`pci-0000:00:10.0`) -- the same for every
/// boot of it, the one broken again too, so that what it claims of its
/// screen and its network is there.
pub(crate) fn its_hardware(at: &Path, network: machine::Network) -> machine::Machine {
    machine::Machine {
        memory: machine::mebibytes(3072),
        processors: std::num::NonZeroU32::new(2).expect("two"),
        cards: vec![card("52:54:00:00:04:03", Some(0x10), network)],
        display: machine::Display::Vga,
        ..described(at)
    }
}

/// How many pictures a second apart are the same once the screen is still:
/// four, three seconds, so that a text cursor still blinking -- GTK blinks
/// it every 1.2 seconds for the first ten after a window has the focus --
/// is not taken for a still screen.
const STILL: usize = 4;

/// The screen once it is still: [`STILL`] pictures a second apart the same.
fn settled(machine: &Machine, what: &str) -> Picture {
    let deadline = Instant::now() + Timeout::Boot.duration();
    let mut same = 0;
    let mut before: Option<Picture> = None;
    loop {
        let now = machine
            .screen()
            .unwrap_or_else(|error| panic!("{what}: {}", atomos_error::said(&error)));
        if before
            .as_ref()
            .is_some_and(|before| before.differing(&now, 0) == Some(0))
        {
            same += 1;
            if same + 1 >= STILL {
                return now;
            }
        } else {
            same = 0;
        }
        assert!(
            Instant::now() < deadline,
            "{what}: the screen did not settle\n{}",
            tail(&plain(&machine.said()))
        );
        before = Some(now);
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// Keys pressed in an app's window before its picture is taken: the Clocks
/// open on the World page, which shows the time of day with no world clock,
/// and a picture of the time is a picture of the moment it was taken; so
/// the Alarms page, `Alt+2`, whose empty state is the same at any hour.
const BEFORE_THE_PICTURE: &[(&str, &[&str])] = &[("atomos-clocks", &["alt", "2"])];

/// What the compositor says once it serves, on the machine's screen.
const SERVING: &str = "serving wayland-1 on DISPLAY-1, 1280x800";

/// Waits until the compositor says it serves on the machine's screen, and
/// answers when it said so, by the kernel's clock: the time from the
/// kernel's start to the desktop's, as the journal stamps the line on the
/// console.
pub(crate) fn served(machine: &Machine) -> Duration {
    let deadline = Instant::now() + Timeout::Boot.duration();
    loop {
        let said = plain(&machine.said());
        if let Some(at) = said
            .lines()
            .find(|line| line.contains(SERVING))
            .and_then(kernel_time)
        {
            return at;
        }
        assert!(
            Instant::now() < deadline,
            "the compositor never said it serves on the screen\n{}",
            tail(&said)
        );
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// The kernel's time a console line is stamped with, `[    7.075637] ...`.
fn kernel_time(line: &str) -> Option<Duration> {
    let stamp = line.trim_start().strip_prefix('[')?.split_once(']')?.0;
    stamp
        .trim()
        .parse::<f64>()
        .ok()
        .map(Duration::from_secs_f64)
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
/// took and in how many frames: "... over 500 ms in 31 frames".
const PASSAGE: &str = "the content was revealed over ";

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
/// the session: the reveal's 500 ms and a margin for a loaded VM.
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
/// again at once (`kms.rs`), and the screen is black until that frame's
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
        // taken counts for it, so that a line late on the serial line
        // never makes a picture of the session look early.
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
                    kernel: said.lines().rev().find_map(kernel_time),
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
        .and_then(kernel_time)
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
    let early: Vec<_> = watched
        .taken
        .iter()
        .filter(|taken| !taken.revealed && !cleared.contains(&taken.at))
        .filter(logo_changed)
        .map(|taken| taken.at)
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
    // The reveal is a fade, not a jump: the compositor drew a frame at
    // least between the covered and the shown, as it says from the
    // presentation times of the frames it flipped -- QEMU answers a
    // picture as rarely as once a second while the software rasteriser
    // draws, too rarely to see a fade of half a second; the pictures that
    // did show the background part covered are counted beside.
    let passage = said
        .lines()
        .find_map(|line| Some(line.split_once(PASSAGE)?.1.trim()))
        .unwrap_or_else(|| panic!("the compositor said no reveal's frames\n{}", tail(said)));
    let frames = passage
        .split_once(" ms in ")
        .and_then(|(_, frames)| frames.strip_suffix(" frames")?.parse::<u32>().ok())
        .unwrap_or_else(|| panic!("no frames in {passage:?}"));
    let between = watched
        .taken
        .iter()
        .filter(|taken| taken.between > 0.5)
        .count();
    println!(
        "the session was revealed over {passage}; {between} picture(s) between the handover \
         frame and the session"
    );
    assert!(
        frames >= 3,
        "the session jumped in: {frames} frames from covered to shown"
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

/// Waits until `ada` can log in to `machine` over SSH, on `port` with
/// `key`, within the bound of a boot.
fn once_ada_logs_in(machine: &Machine, port: u16, key: &Path) {
    let until = Instant::now() + Timeout::Boot.duration();
    while !logged_in(port, key, "true").0 {
        assert!(
            Instant::now() < until,
            "ada could not log in:\n{}",
            tail(&plain(&machine.said()))
        );
        std::thread::sleep(Duration::from_secs(3));
    }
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
/// the session is revealed, read from `/proc` by `ada`, whose process it
/// is. Said for the record, and held to be there.
pub(crate) fn the_compositor_s_cost(watched: &FromPowerOn, port: u16, key: &Path) {
    let read = as_ada(
        port,
        key,
        "pid=$(systemctl show -p MainPID --value atomos-desktop.service) && \
         cat /proc/$pid/stat && grep '^Pss:' /proc/$pid/smaps_rollup",
        "the compositor's process read from /proc",
    );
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

/// Runs `script` as `ada`, in a login of hers, and fails saying `what`
/// where it fails.
fn as_ada(port: u16, key: &Path, script: &str, what: &str) -> String {
    let (ran, said) = logged_in(port, key, script);
    assert!(ran, "{what}: {said}");
    said
}

/// Every app of the kit, started alone in the session by `ada`'s service
/// manager, draws its window: the screen, once still, is held to the app's
/// reference picture. The apps the session started are stopped first, so
/// that each is alone on the screen.
pub(crate) fn every_app_draws(machine: &Machine, port: u16, key: &Path) {
    once_ada_logs_in(machine, port, key);
    let units: Vec<String> = atomos_config::schema::desktop::APPS
        .iter()
        .map(|app| format!("app-{}.service", app.identifier))
        .collect();
    // The session started every one: each is running, once it has come
    // up -- a unit still starting says `activating`, and six apps starting
    // beside the compositor on a busy machine take their time.
    let up_by = Instant::now() + Timeout::Start.duration();
    loop {
        let running = as_ada(
            port,
            key,
            &format!("systemctl --user is-active {}", units.join(" ")),
            "the session's apps are not all running",
        );
        if running.lines().filter(|line| *line == "active").count() == units.len() {
            break;
        }
        assert!(
            Instant::now() < up_by,
            "the session's apps did not all come up:\n{running}"
        );
        std::thread::sleep(Duration::from_secs(1));
    }
    as_ada(
        port,
        key,
        &format!("systemctl --user stop {}", units.join(" ")),
        "the apps could not be stopped",
    );
    let empty = settled(machine, "no app on the screen");
    assert!(
        empty.share_of(BACKGROUND, 2) > 0.99,
        "the screen is not the compositor's background alone: mostly {:?}",
        empty.commonest()
    );
    let references = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/desktop");
    for (app, unit) in atomos_config::schema::desktop::APPS.iter().zip(&units) {
        as_ada(
            port,
            key,
            &format!("systemctl --user start {unit}"),
            &format!("{} could not be started", app.program),
        );
        // Drawn: the screen is the background no more, and still.
        let deadline = Instant::now() + Timeout::Boot.duration();
        let drawn = loop {
            let shown = settled(machine, app.program);
            if shown.share_of(BACKGROUND, 2) < 0.95 {
                break shown;
            }
            assert!(
                Instant::now() < deadline,
                "{} drew no window\n{}",
                app.program,
                tail(&plain(&machine.said()))
            );
            std::thread::sleep(Duration::from_secs(1));
        };
        let drawn = match BEFORE_THE_PICTURE
            .iter()
            .find(|(program, _)| *program == app.program)
        {
            Some((_, keys)) => {
                machine
                    .press_together(keys)
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
                settled(machine, app.program)
            }
            None => drawn,
        };
        let reference = references.join(format!("{}.ppm.gz", app.program));
        let differing = atomos_testkit::screen::held_to(&drawn, &reference, SLACK)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        println!(
            "{}: {differing:?} pixel(s) differ from its reference",
            app.program
        );
        assert_eq!(
            differing,
            Some(0),
            "{} drew other than {}: look at the screen with ATOMOS_BLESS=1, and keep it \
             where it is meant",
            app.program,
            reference.display()
        );
        as_ada(
            port,
            key,
            &format!("systemctl --user stop {unit}"),
            &format!("{} could not be stopped", app.program),
        );
        let _ = settled(machine, "the app gone");
    }
}

/// An alarm rung while the Clocks are closed opens them, where no
/// notification server runs to show its Stop and Snooze: the stand-in for
/// the notification daemon (M22.12). The alarm, set through the alarm
/// service's interface to ring two minutes on, rings; the bus starts the
/// Clocks for their name by their unit, and their window -- the ringing
/// page -- is on the screen; then the alarm is stopped and taken away.
pub(crate) fn an_alarm_opens_the_clocks(machine: &Machine, port: u16, key: &Path) {
    let clocks = format!("app-{}.service", atomos_config::schema::desktop::CLOCKS);
    let state = |what: &str| {
        as_ada(
            port,
            key,
            &format!("systemctl --user is-active {clocks} || true"),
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
            "{CALL} StopAlarm s {id} && {CALL} RemoveAlarm s {id} && systemctl --user stop {clocks}"
        ),
        "the alarm could not be stopped",
    );
}

/// The screen's size, as the compositor serves it ([`SERVING`]).
const SCREEN: (u32, u32) = (1280, 800);

/// An app as [`two_apps_arranged`] places it: started, the keys pressed
/// together once it draws, then dragged by its header bar from `from` to
/// `to` on the screen.
struct Arranged {
    /// Its application identifier, the name of its unit.
    identifier: &'static str,
    /// The keys pressed together once it draws, or none.
    keys: &'static [&'static str],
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
/// draws. Every app is stopped before, as [`every_app_draws`] leaves them.
pub(crate) fn two_apps_arranged(machine: &Machine, port: u16, key: &Path) {
    let mut before = settled(machine, "no app on the screen");
    // Each app started, drawn, then dragged by an empty part of its header
    // bar -- the Clocks' between its + button and its tabs, the
    // Calculator's between its back button and its mode -- by as much as
    // `to` is from `from`.
    let apps = [
        Arranged {
            identifier: "de.ts13.atomos.Clocks",
            keys: &["alt", "2"],
            from: (320, 78),
            to: (200, 78),
        },
        Arranged {
            identifier: "de.ts13.atomos.Calculator",
            keys: &[],
            from: (540, 236),
            to: (916, 276),
        },
    ];
    for Arranged {
        identifier,
        keys,
        from,
        to,
    } in apps
    {
        as_ada(
            port,
            key,
            &format!("systemctl --user start app-{identifier}.service"),
            &format!("{identifier} could not be started"),
        );
        let deadline = Instant::now() + Timeout::Boot.duration();
        let mut drawn = loop {
            let shown = settled(machine, identifier);
            if shown != before {
                break shown;
            }
            assert!(
                Instant::now() < deadline,
                "{identifier} drew no window\n{}",
                tail(&plain(&machine.said()))
            );
            std::thread::sleep(Duration::from_secs(1));
        };
        if !keys.is_empty() {
            machine
                .press_together(keys)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            drawn = settled(machine, identifier);
        }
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
    atomos_testkit::screen::point(&mut machine.monitor().expect("QMP"), (1220, 760), SCREEN)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let arranged = settled(machine, "the two apps");
    let reference = Path::new(env!("CARGO_MANIFEST_DIR")).join(ARRANGED);
    let differing = atomos_testkit::screen::held_to(&arranged, &reference, SLACK)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    println!("the two apps arranged: {differing:?} pixel(s) differ from the reference");
    assert_eq!(
        differing,
        Some(0),
        "the two apps arranged are drawn other than {}: look at the screen with \
         ATOMOS_BLESS=1, and keep it where it is meant",
        reference.display()
    );
}

/// The reference picture of [`two_apps_arranged`], from the crate: the
/// picture of the atomos Desktop the website shows (`site/site.yaml`).
const ARRANGED: &str = "tests/golden/desktop/arranged.ppm.gz";

#[test]
fn a_console_line_s_stamp_is_the_kernel_s_time() {
    assert_eq!(
        kernel_time("[    7.075637] env[611]: serving wayland-1"),
        Some(Duration::from_secs_f64(7.075_637))
    );
    assert_eq!(kernel_time("env[611]: serving wayland-1"), None);
    assert_eq!(kernel_time("[ soon ] serving"), None);
}

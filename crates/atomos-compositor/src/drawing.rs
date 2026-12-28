// SPDX-License-Identifier: GPL-3.0-or-later

//! What the machine draws with -- its GPU, or Mesa's software rasteriser --
//! decided by one function for the units of the session that start with
//! the compositor (the coordinator's ruling of 2026-12-24, block
//! 00-shellinimage).
//!
//! The compositor draws on the card logind hands it, by one path whatever
//! the GPU (`kms`); which of Mesa's drivers answers there is the GPU's own
//! where its card has a render node Mesa has a driver for; elsewhere -- no
//! render node, as on QEMU's VGA, or one Mesa has no driver for, as
//! virtio-gpu's without 3D -- Mesa's software rasteriser draws. Which of
//! Mesa's rasterisers that is, and
//! which renderer GTK draws the shell's parts with, are said to them only
//! by their environment, read as Mesa makes its software screen and as GTK
//! first realizes a window: neither asks a program. And neither may be
//! llvmpipe or GTK's GL renderer on it there, as llvmpipe compiles each
//! shader into code it runs, which the units' `MemoryDenyWriteExecute=`
//! refuses.
//!
//! So `atomos-drawing.service` runs this function before the session's
//! units start -- the compositor's own binary, `atomos-compositor --drawing
//! PATH`, as an account of its own in the render group -- and writes what it
//! found: nothing for the GPU, [`SOFTWARE`] where the machine draws in
//! software, a file written whole and renamed into place
//! ([`write_environment`]). systemd reads it into the compositor's unit and
//! the parts' (`EnvironmentFile=`): softpipe, which interprets every
//! shader and needs no code made at run time, for Mesa, and GTK's cairo
//! renderer for the parts, which keeps Mesa out of them altogether and
//! draws them in a tenth of the memory (measurement 0193, amended
//! 2026-12-24). The compositor waits for the card as the step does
//! ([`awaited`]), makes its renderer on the card, and says a warning naming
//! both where that renderer is not what the file was written for
//! ([`Told`]).
//!
//! The step holds the card's render node open from its first open until
//! the compositor has the card ([`Hold`], [`watched`], [`until_opened`]),
//! for this reason alone. The kernel counts the opens of a DRM device across
//! all its nodes, the render node's among them, and at the last close
//! restores its console's own picture over whatever the screen showed
//! (`drm_release`, `drm_lastclose`, the fbdev emulation's restore): a step
//! that closed the node before the compositor opened the card would put
//! that picture -- black, where no console has drawn -- between the
//! firmware's logo and the session. Once the compositor has the card, the
//! step lets go; a session that fails for good no longer needs the step,
//! which systemd then stops, and the console comes back at its last close.
//! The hold draws nothing: the renderer the step made to decide is gone
//! once it answered, and the compositor, which opens no render node before
//! the card, holds none.
//!
//! A card may not be there yet as the session starts, or be the firmware's
//! framebuffer alone -- simpledrm's, which stands as a card without a
//! render node until the GPU's own driver takes the screen over. Either is
//! waited for, as udev's events of DRM devices say a card came
//! ([`AWAITED`] at most), and only a machine whose card is still the
//! firmware's then draws in software: a GPU bound late is never taken for
//! none. The wait is the boot's alone: nothing is waited for once the
//! kernel has run [`BOOT_SETTLED`] ([`left_to_wait`]), so that a later
//! start -- the session's restart, the next login -- and a machine with no
//! card at all, whose session fails at every start until systemd's start
//! limit gives the screen to the consoles, find the machine as it is, at
//! once.

#![expect(
    clippy::disallowed_types,
    reason = "a watch of its own of the device nodes' opens and closes, its mask named until 03-watchkinds' access watch takes it onto atomos-event-loop's FileWatch (ci/owners.tsv, roadmap M22.622)"
)]

use std::ffi::OsStr;
use std::fmt;
use std::fs::File;
use std::io::{self, Write as _};
use std::os::fd::{AsFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use atomos_graphics::{Display, Renderer};
use atomos_journal::message::compositor::{
    COMPOSITOR_CARD_NOT_SETTLED, COMPOSITOR_DRAWING_DIFFERS, COMPOSITOR_RENDER_NODE_RELEASED_EARLY,
};
use atomos_journal::notify::{Supervisor, Watch};
use atomos_journal::{Priority, Said};
use atomos_monotonic::{Deadline, Monotonic, Now as _};
use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::fs::inotify::{self, CreateFlags, EventFlags, WatchFlags};
use atomos_syscall::malformed::Unreadable;
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;

/// Where the kernel lists the DRM devices, each card a directory.
pub const SYSFS: &str = "/sys/class/drm";

/// Where the device nodes of the DRM devices are.
pub const NODES: &str = "/dev/dri";

/// The card the desktop's compositor draws on, as its command line names
/// it unless it names another.
pub const CARD: &str = "/dev/dri/card0";

/// The drivers that show the firmware's framebuffer as a DRM card --
/// simpledrm's, efidrm's, vesadrm's and ofdrm's, by the name of the
/// platform driver each binds -- which stand until the GPU's own driver
/// takes the screen over from them.
pub const FIRMWARE_FRAMEBUFFERS: [&str; 4] = [
    "simple-framebuffer",
    "efi-framebuffer",
    "vesa-framebuffer",
    "of-display",
];

/// How long a card that is not there yet, or is the firmware's framebuffer,
/// is waited for: a GPU's driver binds within seconds of the boot, long
/// before a session starts, where it binds at all.
pub const AWAITED: Duration = Duration::from_secs(10);

/// How long after the kernel's start a card is waited for at all
/// (`CLOCK_BOOTTIME`, the time suspended in it): a GPU's driver binds
/// within seconds of the boot where it binds at all -- the laptop's i915 at
/// 6.0 s, its session at 8.8 s (QA's journal of round 5) --, and a slow
/// disk's boot is given three times that.
pub const BOOT_SETTLED: Duration = Duration::from_secs(30);

/// What is left of the wait for a card, the kernel having run for
/// `booted`: `within` at most, and nothing once the kernel has run
/// [`BOOT_SETTLED`].
#[must_use]
pub fn left_to_wait(within: Duration, booted: Duration) -> Duration {
    within.min(BOOT_SETTLED.saturating_sub(booted))
}

/// The environment of the session's drawing units where the machine draws
/// in software: Mesa's softpipe, and GTK's cairo renderer. The one other
/// environment is none at all.
pub const SOFTWARE: &str = "GALLIUM_DRIVER=softpipe\nGSK_RENDERER=cairo\n";

/// The variable [`SOFTWARE`] names Mesa's rasteriser by, which the
/// compositor reads back from its own environment.
pub const MESA_VARIABLE: &str = "GALLIUM_DRIVER";

/// What the kernel says of a card, read from [`SYSFS`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Seen {
    /// No card of the name, or the firmware's framebuffer alone: the GPU's
    /// own driver may still come.
    NotYet,
    /// The firmware's framebuffer, still, once it was waited for.
    Firmware,
    /// A GPU's card without a render node.
    NoRenderNode,
    /// A GPU's card and the name of its render node in [`NODES`].
    RenderNode(String),
}

/// What the card `card` (a name in [`SYSFS`], `card0`) is, as `sysfs` --
/// a directory laid out as [`SYSFS`] -- says it: the seam the late card's
/// tests lay out a kernel's view in.
#[must_use]
pub fn seen(sysfs: &Path, card: &str) -> Seen {
    let directory = sysfs.join(card);
    let Ok(driver) = std::fs::read_link(directory.join("device/driver")) else {
        return Seen::NotYet;
    };
    let firmware = driver
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| FIRMWARE_FRAMEBUFFERS.contains(&name));
    if firmware {
        return Seen::NotYet;
    }
    let names = std::fs::read_dir(directory.join("device/drm"))
        .into_iter()
        .flatten()
        .filter_map(|entry| {
            entry
                .ok()
                .and_then(|entry| entry.file_name().into_string().ok())
        });
    render_name(names).map_or(Seen::NoRenderNode, Seen::RenderNode)
}

/// The render node's name among a GPU's DRM nodes, `renderD` and its
/// number: the first, by name, if a GPU listed several.
#[must_use]
pub fn render_name(names: impl Iterator<Item = String>) -> Option<String> {
    names
        .filter(|name| {
            name.strip_prefix("renderD").is_some_and(|number| {
                !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit())
            })
        })
        .min()
}

/// What the card is once it is not [`Seen::NotYet`], or `within` passed:
/// `seen` asked again each time `waited` returns -- which waits at most
/// what it is given for a card to come, and says whether it could wait at
/// all. A card not there, or the firmware's framebuffer, at the end, or
/// where nothing can be waited on, is [`Seen::Firmware`]: the machine
/// draws in software.
pub fn settled(
    mut seen: impl FnMut() -> Seen,
    mut waited: impl FnMut(Duration) -> bool,
    within: Duration,
) -> Seen {
    let deadline = Deadline::after(&Monotonic, within);
    loop {
        let now = seen();
        if now != Seen::NotYet {
            return now;
        }
        let left = deadline.left();
        if left.is_zero() || !waited(left) {
            return Seen::Firmware;
        }
    }
}

/// Waits at most `left` for udev to say a DRM device changed -- a card
/// added, or the firmware's taken over -- on `uevents`
/// ([`crate::kms::udev::open`]), and reads what it said; without the
/// socket, waits for nothing, and says so.
#[must_use]
#[expect(
    clippy::disallowed_methods,
    reason = "a wait of its own over poll(2), standing when the row came, granted until 03-seatcanshow deletes it with the wait for the boot that logind's start replaces, by 2027-03-26 (ci/owners.tsv, decision 0149)"
)]
pub fn udev_said(uevents: Option<&OwnedFd>, left: Duration) -> bool {
    let Some(uevents) = uevents else {
        return false;
    };
    let mut polled = [PollFd::new(uevents, PollFlags::IN)];
    // A signal or a failure ends the wait as an event does: the card is
    // read again, and the deadline holds.
    let _woken = atomos_syscall::event::poll(&mut polled, Some(&Timespec::from(left)));
    let mut message = [0_u8; 8192];
    while atomos_syscall::net::recvmsg(
        uevents,
        &mut message,
        atomos_syscall::net::RecvFlags::DONTWAIT,
    )
    .is_ok()
    {}
    true
}

/// Why the machine draws in software.
#[derive(Debug)]
pub enum Software {
    /// Its card is the firmware's framebuffer, or none came.
    NoGpu,
    /// Its GPU has no render node.
    NoRenderNode,
    /// Its render node could not be opened.
    Unopened {
        /// The render node.
        node: PathBuf,
        /// Why it could not be opened.
        error: io::Error,
    },
    /// Mesa has no driver of its own for the GPU: its software rasteriser
    /// answered for the render node.
    NoDriver {
        /// The render node.
        node: PathBuf,
    },
    /// No renderer could be made on the render node.
    Refused {
        /// The render node.
        node: PathBuf,
        /// Why no renderer could be made.
        error: atomos_graphics::Error,
    },
}

impl fmt::Display for Software {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoGpu => write!(
                formatter,
                "no GPU's card came, within {} s and by {} s after the kernel's start: the \
                 firmware's framebuffer or none",
                AWAITED.as_secs(),
                BOOT_SETTLED.as_secs()
            ),
            Self::NoRenderNode => formatter.write_str("the GPU has no render node"),
            Self::Unopened { node, error } => {
                write!(
                    formatter,
                    "{} could not be opened: {}",
                    node.display(),
                    atomos_error::said(error)
                )
            }
            Self::NoDriver { node } => {
                write!(formatter, "Mesa has no driver for {}", node.display())
            }
            Self::Refused { node, error } => write!(
                formatter,
                "no renderer could be made on {}: {}",
                node.display(),
                atomos_error::said(error)
            ),
        }
    }
}

/// What the machine draws with.
#[derive(Debug)]
pub enum Drawing {
    /// Its GPU.
    Gpu {
        /// The render node the renderer was made on.
        node: PathBuf,
        /// The renderer's name, as GL names it: the renderer itself is let
        /// go once it answered.
        renderer: String,
    },
    /// Mesa's software rasteriser, and why.
    Software(Software),
}

impl Drawing {
    /// What `atomos-drawing.service` says it found: the GPU and its
    /// renderer, or why the machine draws in software, and the environment
    /// the session's units start with.
    #[must_use]
    pub fn said(&self) -> String {
        match self {
            Self::Gpu { node, renderer } => format!(
                "the machine draws on the GPU, with {renderer} on {}: the session's units start \
                 with no environment of their own",
                node.display()
            ),
            Self::Software(why) => format!(
                "the machine draws in software, as {why}: the session's units start with {}",
                SOFTWARE.trim_end().replace('\n', " and ")
            ),
        }
    }

    /// The environment the session's drawing units start with: none for
    /// the GPU, [`SOFTWARE`] otherwise -- nothing else, ever.
    #[must_use]
    pub fn environment(&self) -> &'static str {
        match self {
            Self::Gpu { .. } => "",
            Self::Software(_) => SOFTWARE,
        }
    }
}

/// What the session's units were started for, as the compositor's own
/// environment tells it: a desktop's units read the file
/// `atomos-drawing.service` wrote, which names Mesa's rasteriser
/// ([`MESA_VARIABLE`]) where the machine draws in software and nothing for
/// the GPU; a kiosk's read none, so there is nothing to compare with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Told {
    /// No drawing unit's file: a kiosk's, or a greeter's.
    Nothing,
    /// The units were started for the GPU.
    Gpu,
    /// The units were started for software.
    Software,
}

impl Told {
    /// What a desktop's compositor (`desktop`) was told, by the value of
    /// [`MESA_VARIABLE`] in its environment (`mesa`); [`Told::Nothing`]
    /// for any other's.
    #[must_use]
    pub fn of(desktop: bool, mesa: Option<&str>) -> Self {
        match (desktop, mesa) {
            (false, _) => Self::Nothing,
            (true, None) => Self::Gpu,
            (true, Some(_)) => Self::Software,
        }
    }

    /// The line a compositor whose renderer on the card is a software
    /// rasteriser where `software` says where that is not what the units
    /// were started for: a warning naming both, as the session's units were
    /// started for what `atomos-drawing.service` found and the compositor
    /// draws otherwise; nothing where they agree, or nothing was told.
    #[must_use]
    pub fn otherwise(self, software: bool) -> Option<Said> {
        let (unit, own) = match (self, software) {
            (Self::Gpu, true) => ("the GPU", "in software"),
            (Self::Software, false) => ("software", "on the GPU"),
            (Self::Nothing, _) | (Self::Gpu, false) | (Self::Software, true) => return None,
        };
        Some((
            Priority::Warning,
            &COMPOSITOR_DRAWING_DIFFERS,
            format!(
                "atomos-drawing.service found the machine drawing with {unit}, so the desktop \
                 shell's parts started for it, but the compositor draws {own}: the next session \
                 starts both as the drawing unit then finds it"
            ),
        ))
    }
}

/// What the machine draws with, as [`decided`] found it, and the hold of
/// the card's render node it opened to find that out.
#[derive(Debug)]
pub struct Found {
    /// What the machine draws with.
    pub drawing: Drawing,
    /// The render node, where it was opened: held until it is let go
    /// ([`let_go`]), so that no close of the decision's is the device's
    /// last before the compositor has the card.
    pub hold: Option<Hold>,
}

/// The card's render node held open, from the decision's open of it until
/// the compositor has the card: the opened file again, which the renderer
/// made on it may have closed -- one open file, whose last close alone is
/// the device's, at which the kernel puts its console's picture on the
/// screen. It draws nothing and gives its descriptor to nothing: no
/// renderer is made on it, nor anything read through it; the decision
/// alone makes one ([`on_render_node`]), and it ends as it is dropped.
#[derive(Debug)]
pub struct Hold {
    /// The open of the render node, kept for its close alone.
    _node: OwnedFd,
}

/// What the machine draws with: the card `card` (`/dev/dri/card0`)
/// settled ([`settled`], udev's DRM events on `uevents` waited on for
/// `within` at most -- [`AWAITED`] -- and only within [`BOOT_SETTLED`] of
/// the kernel's start, [`left_to_wait`]; where the boot's clock cannot be
/// read, `within` whole), then a renderer made on its render
/// node, a GPU's where it is not Mesa's software rasteriser. The function
/// `atomos-drawing.service` decides by; the compositor decides nothing and
/// draws on the card logind hands it.
#[must_use]
pub fn decided(card: &Path, within: Duration, uevents: Option<&OwnedFd>) -> Found {
    found(
        (Path::new(SYSFS), Path::new(NODES)),
        card,
        left_to_wait(within, booted()),
        uevents,
    )
}

/// The card `card` waited for as [`decided`] waits for it, and nothing
/// opened: the compositor's wait before it takes the card from logind -- a
/// kiosk's among them, which no drawing unit precedes -- and what it is to
/// say of a card that did not settle ([`unsettled`]).
#[must_use]
pub fn awaited(card: &Path, within: Duration, uevents: Option<&OwnedFd>) -> Option<Said> {
    unsettled(
        &settled_in(
            Path::new(SYSFS),
            card,
            left_to_wait(within, booted()),
            uevents,
        ),
        card,
    )
}

/// What the compositor says of the card `card` as it was `seen` once
/// waited for ([`settled`]): nothing where a GPU's card settled; a warning
/// where none did -- no card of the name, or the firmware's framebuffer
/// alone, which [`settled`] does not tell apart once its time is up --
/// since it then takes whatever logind hands over at that path.
#[must_use]
pub fn unsettled(seen: &Seen, card: &Path) -> Option<Said> {
    match seen {
        Seen::RenderNode(_) | Seen::NoRenderNode => None,
        Seen::NotYet | Seen::Firmware => Some((
            Priority::Warning,
            &COMPOSITOR_CARD_NOT_SETTLED,
            format!(
                "no GPU's card settled at {} before the screen was taken, only the firmware's \
                 framebuffer or none: the compositor takes what logind hands over there",
                card.display()
            ),
        )),
    }
}

/// How long the kernel has run (`CLOCK_BOOTTIME`, the time suspended in
/// it); nought where its clock cannot be read, so that a card is then
/// waited for whole.
fn booted() -> Duration {
    Monotonic
        .boot()
        .map_or(Duration::ZERO, |now| Duration::from_secs(now.as_secs()))
}

/// The card `card` settled ([`settled`]), the kernel's view of it in
/// `sysfs`, udev's DRM events on `uevents` waited on for `left` at most.
fn settled_in(sysfs: &Path, card: &Path, left: Duration, uevents: Option<&OwnedFd>) -> Seen {
    let name = card
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default();
    settled(|| seen(sysfs, name), |left| udev_said(uevents, left), left)
}

/// What the machine draws with, as [`decided`] finds it, the card `card`
/// waited for at most `left` and the kernel's view of it laid out in
/// `places` -- [`SYSFS`] and [`NODES`] on a machine: the seam its tests lay
/// a machine out in.
#[must_use]
pub fn found(
    places: (&Path, &Path),
    card: &Path,
    left: Duration,
    uevents: Option<&OwnedFd>,
) -> Found {
    let (sysfs, nodes) = places;
    on_render_node(settled_in(sysfs, card, left, uevents), nodes, made_on)
}

/// A renderer made on the DRM node `node` through GBM, to find out what
/// Mesa draws with on the GPU, and whether it is Mesa's software
/// rasteriser.
///
/// # Errors
///
/// Where GBM, EGL or GL refuse it.
pub fn made_on(node: OwnedFd) -> Result<(Renderer, bool), atomos_graphics::Error> {
    Display::gbm(node).and_then(|display| made_with(&display))
}

/// A renderer made on `display`, and whether it is Mesa's software
/// rasteriser.
fn made_with(display: &Display) -> Result<(Renderer, bool), atomos_graphics::Error> {
    let renderer = Renderer::new(display)?;
    let software = renderer.is_software();
    Ok((renderer, software))
}

/// What the machine draws with, the card `seen` as it is and its render
/// node, where it has one, opened in `nodes`, a renderer `made` on it
/// ([`made_on`]) and let go once it answered -- and the node held
/// ([`Hold`]).
#[must_use]
pub fn on_render_node(
    seen: Seen,
    nodes: &Path,
    made: impl FnOnce(OwnedFd) -> Result<(Renderer, bool), atomos_graphics::Error>,
) -> Found {
    let unheld = |drawing| Found {
        drawing,
        hold: None,
    };
    let name = match seen {
        Seen::NotYet | Seen::Firmware => return unheld(Drawing::Software(Software::NoGpu)),
        Seen::NoRenderNode => return unheld(Drawing::Software(Software::NoRenderNode)),
        Seen::RenderNode(name) => name,
    };
    let node = nodes.join(name);
    let opened = File::options().read(true).write(true).open(&node);
    let opened: OwnedFd = match opened {
        Ok(file) => file.into(),
        Err(error) => return unheld(Drawing::Software(Software::Unopened { node, error })),
    };
    // The open file again, before the renderer takes the one it is made on
    // and may close it: one file, whose last close alone is the device's.
    let hold = opened.try_clone().ok().map(|node| Hold { _node: node });
    let drawing = match made(opened) {
        Ok((_, true)) => Drawing::Software(Software::NoDriver { node }),
        Ok((renderer, false)) => Drawing::Gpu {
            node,
            renderer: renderer.name().to_owned(),
        },
        Err(error) => Drawing::Software(Software::Refused { node, error }),
    };
    Found { drawing, hold }
}

/// The opens and closes of the files in `nodes` ([`NODES`]) watched, so
/// that [`until_opened`] sees the card's: watched before the compositor
/// may start. The directory, which any account may read, and not the card,
/// which the step's account may not.
///
/// # Errors
///
/// Where the kernel refuses the watch.
pub fn watched(nodes: &Path) -> Result<OwnedFd, Errno> {
    #[expect(
        clippy::disallowed_methods,
        reason = "a watch of its own of the device nodes' opens and closes, granted until 03-watchkinds' access watch takes it onto atomos-event-loop's FileWatch (ci/owners.tsv, roadmap M22.622)"
    )]
    let watch = inotify::init(CreateFlags::empty())?;
    inotify::add_watch(
        &watch,
        nodes,
        WatchFlags::OPEN | WatchFlags::CLOSE_WRITE | WatchFlags::CLOSE_NOWRITE,
    )?;
    Ok(watch)
}

/// Waits until the card named `card` (`card0`) is open, by the opens and
/// closes of it `watch` ([`watched`]) told since it was set: until it was
/// opened more often than it was closed, so that a short open closed again
/// -- anybody's, before the compositor's -- is no reason to let go. A close
/// of an open from before the watch counts for nothing. No bound: the step
/// ends here, or by systemd's stop once nothing needs it; `supervisor` told
/// it is alive at every half of its watchdog's time ([`Watch`],
/// D-20261224-1434-20) as it waits, which waits no longer: a wait a
/// signal's handler interrupts goes on with the time left to the beat
/// (`atomos_syscall::event::poll`), never the whole of it, so that no run
/// of signals puts the beat off past the watchdog (coretech-r23).
///
/// # Errors
///
/// Where `watch` cannot be waited on or read, or tells events that are not
/// whole.
pub fn until_opened(
    watch: impl AsFd,
    card: &str,
    supervisor: &mut dyn Supervisor,
) -> Result<(), Unreadable> {
    let mut open: u64 = 0;
    let mut bytes = [0_u8; 4096];
    let card = Some(OsStr::new(card));
    let mut kept_watch = Watch::of(&*supervisor, Instant::now());
    loop {
        let now = Instant::now();
        if let Some(until) = kept_watch.until(supervisor, now, None) {
            let due = until.saturating_duration_since(now);
            // Waited for on a loop of the wait's own, never a poll of the
            // program's own (decision 0279 §2); a wait that could not be
            // made is read through, and the read says what is wrong.
            let waited = atomos_event_loop::ready_within(
                &watch,
                atomos_event_loop::Interest::READ,
                Some(due),
            );
            if waited.is_ok_and(|ready| ready == atomos_event_loop::Readiness::EMPTY) {
                continue;
            }
        }
        let read =
            atomos_syscall::io::retry_on_intr(|| atomos_syscall::io::read(&watch, &mut bytes))?;
        for event in inotify::read(&bytes[..read])? {
            if event.name.as_deref() != card {
                continue;
            }
            if event.mask.contains(EventFlags::OPEN) {
                open = open.saturating_add(1);
            }
            if event
                .mask
                .intersects(EventFlags::CLOSE_WRITE | EventFlags::CLOSE_NOWRITE)
            {
                open = open.saturating_sub(1);
            }
        }
        if open > 0 {
            return Ok(());
        }
    }
}

/// What the step does once it is ready: holds `found`'s render node, where
/// it opened one, until the card `card` (`/dev/dri/card0`) is open by the
/// opens `watch` ([`watched`]) tells ([`until_opened`]), then lets go of
/// it; and what it says of that -- a warning where the opens could not be
/// watched, and it let go at once.
#[must_use]
pub fn let_go(
    found: Found,
    watch: Result<OwnedFd, Errno>,
    card: &Path,
    supervisor: &mut dyn Supervisor,
) -> Said {
    let Found { hold, .. } = found;
    let Some(held) = hold else {
        return crate::journal::render_node_released(
            "holds no render node, as it opened none".to_owned(),
        );
    };
    let name = card
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default();
    let watched = match watch {
        Ok(watch) => until_opened(&watch, name, supervisor)
            .map_err(|unreadable| atomos_error::said(&unreadable)),
        Err(errno) => Err(atomos_error::said(&errno)),
    };
    drop(held);
    match watched {
        Ok(()) => crate::journal::render_node_released(format!(
            "lets go of the render node: {} is open, the compositor's",
            card.display()
        )),
        Err(why) => (
            Priority::Warning,
            &COMPOSITOR_RENDER_NODE_RELEASED_EARLY,
            format!(
                "lets go of the render node before the compositor has the card, as its opens \
                 cannot be watched, and the console's picture may show until the session \
                 draws: {why}"
            ),
        ),
    }
}

/// Writes `environment` to `path` whole, readable by every unit that
/// reads it, by the one way a file's content is replaced
/// (`atomos_syscall_process::replacement`, §5d rule 52): systemd reads
/// the one or the other and never a part.
///
/// # Errors
///
/// Where the replacement cannot be written or put in place.
pub fn write_environment(path: &Path, environment: &str) -> Result<(), io::Error> {
    use atomos_syscall_process::replacement::{Attributes, Existing, replace};
    replace(
        path,
        Attributes::mode(0o644),
        Existing::Replaced,
        |mut file| file.write_all(environment.as_bytes()),
    )
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::fs::File;
    use std::io::Write as _;
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;
    use std::path::Path;
    use std::time::Duration;

    use atomos_graphics::{Display, Renderer};
    use atomos_journal::Priority;
    use atomos_journal::message::compositor::{
        COMPOSITOR_CARD_NOT_SETTLED, COMPOSITOR_DRAWING_DIFFERS, COMPOSITOR_RENDER_NODE_RELEASED,
        COMPOSITOR_RENDER_NODE_RELEASED_EARLY,
    };
    use atomos_journal::notify::Systemd;

    use super::{
        AWAITED, BOOT_SETTLED, Drawing, FIRMWARE_FRAMEBUFFERS, SOFTWARE, Seen, Software, Told,
        found, left_to_wait, made_on, made_with, on_render_node, render_name, seen, settled,
        udev_said, unsettled, until_opened, watched, write_environment,
    };

    /// A card `card` laid out in `sysfs` as the kernel lists one: its
    /// device's driver `driver`, and its DRM nodes `nodes`.
    fn card(sysfs: &Path, card: &str, driver: &str, nodes: &[&str]) {
        let device = sysfs.join(card).join("device");
        std::fs::create_dir_all(device.join("drm")).expect("the card's directories");
        let _gone = std::fs::remove_file(device.join("driver"));
        std::os::unix::fs::symlink(
            format!("../../../bus/platform/drivers/{driver}"),
            device.join("driver"),
        )
        .expect("the card's driver");
        for node in nodes {
            std::fs::create_dir_all(device.join("drm").join(node)).expect("a node");
        }
    }

    /// A renderer on the surfaceless display, whatever draws it.
    fn renderer() -> Renderer {
        Renderer::new(&Display::surfaceless().expect("a surfaceless display")).expect("a renderer")
    }

    /// Requirement: a card is a GPU's, with or without a render node, or
    /// not yet one -- none there, or the firmware's framebuffer, which
    /// stands until the GPU's driver takes the screen over. Technique:
    /// equivalence partitioning over the kernel's listing of a card.
    /// Oracle: the kernel's layout of `/sys/class/drm`.
    #[test]
    fn a_card_is_told_by_its_driver_and_its_nodes() {
        let sysfs = tempfile::tempdir().expect("a directory");
        assert_eq!(seen(sysfs.path(), "card0"), Seen::NotYet, "no card");
        for firmware in FIRMWARE_FRAMEBUFFERS {
            card(sysfs.path(), "card0", firmware, &["card0"]);
            assert_eq!(seen(sysfs.path(), "card0"), Seen::NotYet, "{firmware}");
        }
        card(sysfs.path(), "card0", "bochs-drm", &["card0"]);
        assert_eq!(seen(sysfs.path(), "card0"), Seen::NoRenderNode);
        card(
            sysfs.path(),
            "card1",
            "i915",
            &["card1", "renderD129", "renderD128"],
        );
        assert_eq!(
            seen(sysfs.path(), "card1"),
            Seen::RenderNode("renderD128".to_owned())
        );
    }

    #[test]
    fn the_render_node_is_told_from_a_gpu_s_other_nodes() {
        let named = |names: &[&str]| render_name(names.iter().map(|&name| name.to_owned()));
        assert_eq!(
            named(&["card0", "renderD128", "controlD64"]),
            Some("renderD128".to_owned())
        );
        assert_eq!(named(&["card1"]), None, "a GPU with no render node");
        assert_eq!(named(&[]), None);
        assert_eq!(named(&["renderD", "renderDx", "render128"]), None);
        assert_eq!(
            named(&["renderD129", "renderD128"]),
            Some("renderD128".to_owned()),
            "the first by name"
        );
    }

    /// Requirement: a GPU whose driver binds after the session began to
    /// start -- the firmware's framebuffer first, simpledrm's, then i915
    /// taking the screen over -- is drawn on, never taken for none.
    /// Technique: state transition through the seam of the kernel's
    /// listing, the GPU's driver bound while the wait for it runs. Oracle:
    /// the card as the kernel lists it after the takeover.
    #[test]
    fn a_gpu_bound_after_the_firmware_s_framebuffer_is_waited_for() {
        let sysfs = tempfile::tempdir().expect("a directory");
        card(sysfs.path(), "card0", "simple-framebuffer", &["card0"]);
        let waits = Cell::new(0);
        let found = settled(
            || seen(sysfs.path(), "card0"),
            |_| {
                waits.set(waits.get() + 1);
                card(sysfs.path(), "card0", "i915", &["card0", "renderD128"]);
                true
            },
            AWAITED,
        );
        assert_eq!(found, Seen::RenderNode("renderD128".to_owned()));
        assert_eq!(waits.get(), 1, "one event, then the card");
    }

    /// Requirement: a machine with nothing but the firmware's framebuffer,
    /// or no card at all, draws in software once the wait ends -- at its
    /// bound, or at once where nothing can be waited on. Technique:
    /// boundary values of the wait. Oracle: the bound given.
    #[test]
    fn the_firmware_s_framebuffer_alone_draws_in_software_at_the_wait_s_end() {
        // A bound of nought: ended as soon as it is asked, waiting on no
        // clock -- that the wait is the bound's is the next test's.
        let found = settled(|| Seen::NotYet, |_| true, Duration::ZERO);
        assert_eq!(found, Seen::Firmware);
        let asked = Cell::new(0);
        let found = settled(
            || {
                asked.set(asked.get() + 1);
                Seen::NotYet
            },
            |_| false,
            AWAITED,
        );
        assert_eq!(
            (found, asked.get()),
            (Seen::Firmware, 1),
            "nothing to wait on"
        );
        assert_eq!(
            settled(|| Seen::NoRenderNode, |_| true, AWAITED),
            Seen::NoRenderNode
        );
    }

    /// Requirement: the wait for udev's word ends at its bound, and
    /// without udev's socket at once. Technique: a socket nothing is sent
    /// on. Oracle: the bound given.
    #[test]
    fn udev_s_word_is_waited_for_within_the_bound() {
        let (socket, mut peer) = UnixStream::pair().expect("a socket pair");
        let socket = OwnedFd::from(socket);
        // Nothing said within a bound of nought: answered at once, as
        // nothing more to read; without the socket, nothing to wait on.
        assert!(udev_said(Some(&socket), Duration::ZERO));
        assert!(!udev_said(None, AWAITED));
        // What udev said is read whole: nothing of it is left to wake the
        // next wait.
        peer.write_all(b"add@/devices/card1").expect("a word sent");
        peer.write_all(b"change@/devices/card1").expect("another");
        assert!(udev_said(Some(&socket), Duration::ZERO));
        let mut left = [0_u8; 64];
        assert!(
            atomos_syscall::net::recvmsg(
                &socket,
                &mut left,
                atomos_syscall::net::RecvFlags::DONTWAIT
            )
            .is_err()
        );
    }

    /// Requirement: the machine is found as the kernel lays it out: no
    /// card -- and nothing to wait on -- draws in software at once, and a
    /// GPU's card is drawn on by its render node. Technique: the
    /// function's seam, a kernel's view laid out. Oracle: the kernel's
    /// layout of `/sys/class/drm` and `/dev/dri`.
    #[test]
    fn the_machine_is_found_as_the_kernel_lays_it_out() {
        let sysfs = tempfile::tempdir().expect("a directory");
        let nodes = tempfile::tempdir().expect("a directory");
        let places = (sysfs.path(), nodes.path());
        let card0 = Path::new("/dev/dri/card0");
        assert!(matches!(
            found(places, card0, AWAITED, None).drawing,
            Drawing::Software(Software::NoGpu)
        ));
        card(
            sysfs.path(),
            "card0",
            "virtio_gpu",
            &["card0", "renderD128"],
        );
        assert!(matches!(
            found(places, card0, AWAITED, None).drawing,
            Drawing::Software(Software::Unopened { node, .. }) if node == nodes.path().join("renderD128")
        ));
    }

    /// Requirement: a card that did not settle before the compositor takes
    /// the screen is said, with why, as a warning; a GPU's card, with a
    /// render node or without, says nothing. Technique: equivalence
    /// partitioning over what the kernel says of the card. Oracle: the
    /// four kinds of [`Seen`].
    #[test]
    fn a_card_that_did_not_settle_is_said_and_a_gpu_s_card_is_not() {
        let card = Path::new("/dev/dri/card0");
        let warned = Some((
            Priority::Warning,
            &COMPOSITOR_CARD_NOT_SETTLED,
            "no GPU's card settled at /dev/dri/card0 before the screen was taken, only the \
             firmware's framebuffer or none: the compositor takes what logind hands over there"
                .to_owned(),
        ));
        assert_eq!(unsettled(&Seen::Firmware, card), warned);
        assert_eq!(unsettled(&Seen::NotYet, card), warned);
        assert_eq!(unsettled(&Seen::NoRenderNode, card), None);
        assert_eq!(
            unsettled(&Seen::RenderNode("renderD128".to_owned()), card),
            None
        );
    }

    /// Requirement: a card is waited for during the boot alone -- the
    /// bound whole early on, what is left of the boot's time near its
    /// end, nothing after it or for a later start. Technique: boundary
    /// values of the kernel's time. Oracle: [`BOOT_SETTLED`].
    #[test]
    fn a_card_is_waited_for_during_the_boot_alone() {
        for (booted, left) in [
            (Duration::ZERO, AWAITED),
            (BOOT_SETTLED.saturating_sub(AWAITED), AWAITED),
            (BOOT_SETTLED.saturating_sub(AWAITED / 2), AWAITED / 2),
            (BOOT_SETTLED, Duration::ZERO),
            (BOOT_SETTLED * 100, Duration::ZERO),
        ] {
            assert_eq!(left_to_wait(AWAITED, booted), left, "{booted:?}");
        }
    }

    /// Requirement: the machine draws on its GPU only where its card has a
    /// render node, it opens, and Mesa's own driver -- not its software
    /// rasteriser -- answers on it; in software otherwise, saying why.
    /// Technique: equivalence partitioning over the card and the renderer
    /// made. Oracle: the requirement's table of which renderer each card
    /// and node give.
    #[test]
    fn the_gpu_draws_only_where_mesa_has_its_own_driver_for_the_render_node() {
        let nodes = tempfile::tempdir().expect("a directory");
        let never = |_: OwnedFd| -> Result<(Renderer, bool), atomos_graphics::Error> {
            panic!("no node to make a renderer on")
        };
        for seen in [Seen::NotYet, Seen::Firmware] {
            assert!(matches!(
                on_render_node(seen, nodes.path(), never).drawing,
                Drawing::Software(Software::NoGpu)
            ));
        }
        assert!(matches!(
            on_render_node(Seen::NoRenderNode, nodes.path(), never).drawing,
            Drawing::Software(Software::NoRenderNode)
        ));
        let node = Seen::RenderNode("renderD128".to_owned());
        assert!(matches!(
            on_render_node(node.clone(), nodes.path(), never).drawing,
            Drawing::Software(Software::Unopened { .. })
        ));
        File::create(nodes.path().join("renderD128")).expect("a node");
        assert!(matches!(
            on_render_node(node.clone(), nodes.path(), made_on).drawing,
            Drawing::Software(Software::Refused { .. })
        ));
        assert!(matches!(
            on_render_node(node.clone(), nodes.path(), |_| Ok((renderer(), true))).drawing,
            Drawing::Software(Software::NoDriver { .. })
        ));
        let drawn = on_render_node(node, nodes.path(), |_| Ok((renderer(), false))).drawing;
        assert!(matches!(&drawn, Drawing::Gpu { node, .. } if node.ends_with("renderD128")));
        assert!(
            format!("{drawn:?}").starts_with("Gpu { node: "),
            "{drawn:?}"
        );
        let (made, software) =
            made_with(&Display::surfaceless().expect("a surfaceless display")).expect("a renderer");
        assert_eq!(software, made.is_software());
    }

    /// Requirement: the session's drawing units start with no environment
    /// of their own on a GPU, and with exactly softpipe and GTK's cairo
    /// renderer in software -- nothing else can reach them. Technique:
    /// every variant of the answer. Oracle: the two contents the
    /// coordinator's ruling of 2026-12-24 allows.
    #[test]
    fn the_units_are_told_nothing_or_exactly_softpipe_and_cairo() {
        assert_eq!(SOFTWARE, "GALLIUM_DRIVER=softpipe\nGSK_RENDERER=cairo\n");
        let nodes = tempfile::tempdir().expect("a directory");
        File::create(nodes.path().join("renderD128")).expect("a node");
        let gpu = on_render_node(
            Seen::RenderNode("renderD128".to_owned()),
            nodes.path(),
            |_| Ok((renderer(), false)),
        )
        .drawing;
        let software = Drawing::Software(Software::NoRenderNode);
        assert_eq!(gpu.environment(), "");
        assert_eq!(software.environment(), SOFTWARE);
        assert_eq!(format!("{software:?}"), "Software(NoRenderNode)");
        let written = nodes.path().join("drawing.env");
        write_environment(&written, software.environment()).expect("written");
        assert_eq!(std::fs::read_to_string(&written).expect("read"), SOFTWARE);
        write_environment(&written, gpu.environment()).expect("written again");
        assert_eq!(std::fs::read_to_string(&written).expect("read"), "");
        assert!(
            !nodes.path().join("drawing.env.new").exists(),
            "renamed into place"
        );
        assert!(write_environment(&nodes.path().join("none/drawing.env"), SOFTWARE).is_err());
    }

    /// Requirement: a desktop's compositor says a warning naming both
    /// where the renderer it made on the card is not what the session's
    /// units were started for, and nothing where they agree; a kiosk's
    /// says nothing, as its units read no drawing unit's file. Technique:
    /// decision table of the profile, the renderer and the environment.
    /// Oracle: the ruling's "one warning naming both" (2026-12-24,
    /// decision 3).
    #[test]
    fn a_compositor_whose_renderer_is_not_the_file_s_says_both() {
        assert_eq!(Told::of(true, None), Told::Gpu);
        assert_eq!(Told::of(true, Some("softpipe")), Told::Software);
        assert_eq!(Told::of(false, None), Told::Nothing);
        assert_eq!(Told::of(false, Some("softpipe")), Told::Nothing);
        assert_eq!(Told::Software.otherwise(true), None);
        assert_eq!(Told::Gpu.otherwise(false), None);
        let (priority, message, line) = Told::Gpu.otherwise(true).expect("a warning");
        assert_eq!(
            (priority, message.id),
            (Priority::Warning, COMPOSITOR_DRAWING_DIFFERS.id)
        );
        assert_eq!(
            line,
            "atomos-drawing.service found the machine drawing with the GPU, so the desktop \
             shell's parts started for it, but the compositor draws in software: the next \
             session starts both as the drawing unit then finds it"
        );
        let (priority, message, line) = Told::Software.otherwise(false).expect("a warning");
        assert_eq!(
            (priority, message.id),
            (Priority::Warning, COMPOSITOR_DRAWING_DIFFERS.id)
        );
        assert!(
            line.contains("with software") && line.contains("draws on the GPU"),
            "{line}"
        );
        for software in [true, false] {
            assert_eq!(Told::Nothing.otherwise(software), None, "a kiosk's");
        }
    }

    /// Requirement: `atomos-drawing.service` says what it found -- the GPU
    /// with its renderer and node, or software with its reason -- and the
    /// environment the units start with. Technique: both variants.
    /// Oracle: the environments of [`SOFTWARE`] and none.
    #[test]
    fn what_was_found_is_said_with_the_units_environment() {
        let gpu = Drawing::Gpu {
            node: Path::new("/dev/dri/renderD128").to_path_buf(),
            renderer: "Mesa Intel(R) Graphics (ADL GT2)".to_owned(),
        };
        assert_eq!(
            gpu.said(),
            "the machine draws on the GPU, with Mesa Intel(R) Graphics (ADL GT2) on \
             /dev/dri/renderD128: the session's units start with no environment of their own"
        );
        assert_eq!(
            Drawing::Software(Software::NoRenderNode).said(),
            "the machine draws in software, as the GPU has no render node: the session's units \
             start with GALLIUM_DRIVER=softpipe and GSK_RENDERER=cairo"
        );
    }

    /// Requirement: each reason for drawing in software is said in words.
    /// Technique: every variant. Oracle: the compositor's lines before this
    /// function moved here.
    #[test]
    fn why_the_machine_draws_in_software_is_said() {
        let node = Path::new("/dev/dri/renderD128").to_path_buf();
        let Err(refused) = made_on(File::open("/dev/null").expect("the null device").into()) else {
            panic!("a renderer on the null device");
        };
        let reasons = [
            Software::NoGpu,
            Software::NoRenderNode,
            Software::Unopened {
                node: node.clone(),
                error: std::io::Error::from_raw_os_error(13),
            },
            Software::NoDriver { node: node.clone() },
            Software::Refused {
                node,
                error: refused,
            },
        ];
        let words: Vec<String> = reasons.iter().map(ToString::to_string).collect();
        assert_eq!(
            words[0],
            "no GPU's card came, within 10 s and by 30 s after the kernel's start: the \
             firmware's framebuffer or none"
        );
        assert_eq!(words[1], "the GPU has no render node");
        assert!(words[2].starts_with("/dev/dri/renderD128 could not be opened"));
        assert_eq!(words[3], "Mesa has no driver for /dev/dri/renderD128");
        assert!(words[4].starts_with("no renderer could be made on /dev/dri/renderD128: "));
    }

    /// Requirement: the render node opened to decide stays open, as the one
    /// open file, however the renderer made on it ended, until the hold is
    /// let go -- and then this process holds it no more; none held where
    /// nothing was opened. Technique: every way the decision ends after an
    /// open, the renderer's own descriptor closed by it; the node's opens
    /// watched, and the descriptors this process holds on it counted.
    /// Oracle: inotify(7)'s `IN_OPEN`, told at each open, and proc(5)'s
    /// `/proc/self/fd`, a link to the file of each descriptor the process
    /// holds. Not `IN_CLOSE_*`: a file's close is told at its last
    /// descriptor's close in any process, and a child another test of this
    /// process starts holds every descriptor until it executes its program
    /// (fork(2)), so that the close is told late.
    #[test]
    fn the_node_opened_to_decide_is_held_however_the_decision_ended() {
        use std::ffi::OsStr;

        use atomos_syscall::fs::inotify::{self, CreateFlags, EventFlags, WatchFlags};
        /// A way the decision's renderer is made.
        type Made = Box<dyn FnOnce(OwnedFd) -> Result<(Renderer, bool), atomos_graphics::Error>>;

        let nodes = tempfile::tempdir().expect("a directory");
        let node = Seen::RenderNode("renderD128".to_owned());
        assert!(
            on_render_node(node.clone(), nodes.path(), made_on)
                .hold
                .is_none()
        );
        assert!(
            on_render_node(Seen::NoRenderNode, nodes.path(), made_on)
                .hold
                .is_none()
        );
        File::create(nodes.path().join("renderD128")).expect("a node");
        // The opens of the node told since the last read, by a watch that
        // never waits.
        #[expect(
            clippy::disallowed_methods,
            reason = "the test's own watch of the node's opens, granted until 03-watchkinds' access watch takes it onto atomos-event-loop's FileWatch (ci/owners.tsv, roadmap M22.622)"
        )]
        let watch = inotify::init(CreateFlags::NONBLOCK).expect("made");
        inotify::add_watch(&watch, nodes.path(), WatchFlags::OPEN).expect("watched");
        let opened_since = || {
            let mut bytes = [0_u8; 4096];
            let read = atomos_syscall::io::read(&watch, &mut bytes).unwrap_or(0);
            let mut opens = 0;
            for event in inotify::read(bytes.get(..read).unwrap_or_default()).expect("whole") {
                assert_eq!(event.name.as_deref(), Some(OsStr::new("renderD128")));
                if event.mask.contains(EventFlags::OPEN) {
                    opens += 1;
                }
            }
            opens
        };
        // The descriptors of this process on the node.
        let path = std::fs::canonicalize(nodes.path().join("renderD128")).expect("the node");
        let on_node = || {
            std::fs::read_dir("/proc/self/fd")
                .expect("this process's descriptors")
                .filter_map(|entry| std::fs::read_link(entry.ok()?.path()).ok())
                .filter(|target| *target == path)
                .count()
        };
        // Each made in turn: the kernel tells two like events in a row as
        // one.
        let ways: [Made; 3] = [
            Box::new(made_on),
            Box::new(|opened| {
                drop(opened);
                Ok((renderer(), true))
            }),
            Box::new(|opened| {
                drop(opened);
                Ok((renderer(), false))
            }),
        ];
        for made in ways {
            let found = on_render_node(node.clone(), nodes.path(), made);
            // Opened once, and still open: the renderer's descriptor is
            // gone, the hold's is the one left.
            assert_eq!((opened_since(), on_node()), (1, 1), "{found:?}");
            let hold = found.hold.expect("held");
            drop(found.drawing);
            assert_eq!(on_node(), 1, "nothing closed with the drawing");
            drop(hold);
            assert_eq!((opened_since(), on_node()), (0, 0), "let go with the hold");
        }
    }

    /// Requirement: D-20261224-1434-20 item 1 -- the drawing step, watched
    /// as every service of atomos's own that runs until it is stopped,
    /// tells systemd it is alive while it holds the render node for the
    /// compositor, its wait cut at each beat. Technique: a watchdog of two
    /// milliseconds; the card opened once three beats were heard. Oracle:
    /// `sd_watchdog_enabled(3)` -- told every half of the watchdog's time; a
    /// wait not cut hears no beat, and the card is opened only at the
    /// answer's timeout.
    #[test]
    fn the_step_is_alive_at_every_beat_while_it_holds() {
        use atomos_testkit::timeout::Timeout;
        let nodes = tempfile::tempdir().expect("a directory");
        let card = nodes.path().join("card0");
        File::create(&card).expect("a card");
        let watch = watched(nodes.path()).expect("watched");
        let told = atomos_journal::notify::Told::watched(std::time::Duration::from_millis(2));
        let opener = {
            let card = card.clone();
            let told = told.clone();
            std::thread::spawn(move || {
                let beats = told
                    .awaited_where("three beats", Timeout::Answer.duration(), |states| {
                        states.len() >= 3
                    })
                    .map(|states| states.len());
                (beats, File::open(&card).expect("the compositor's"))
            })
        };
        assert_eq!(until_opened(&watch, "card0", &mut told.clone()), Ok(()));
        let (beats, kept) = opener.join().expect("opened");
        assert!(matches!(beats, Ok(heard) if heard >= 3), "{beats:?}");
        assert!(
            told.states().iter().all(|said| said == "WATCHDOG=1"),
            "{:?}",
            told.states()
        );
        drop(kept);
    }

    /// Requirement: the step lets go once the card is open, and only while
    /// it is -- not at a short open closed again, nor at another node's
    /// open, nor at the close of an open from before the watch; and the
    /// wait says a descriptor it cannot read. Technique: state transition
    /// of the card's opens through a watch read without waiting, where
    /// `AGAIN` is "it would wait on". Oracle: inotify(7)'s `IN_OPEN` and
    /// `IN_CLOSE_*` of the card's name.
    #[test]
    fn the_step_lets_go_once_the_card_is_held_open_and_not_before() {
        use atomos_syscall::fs::inotify::{self, CreateFlags, WatchFlags};
        use atomos_syscall::malformed::Unreadable;
        use atomos_syscall_process::Errno;

        let nodes = tempfile::tempdir().expect("a directory");
        let card = nodes.path().join("card0");
        File::create(&card).expect("a card");
        File::create(nodes.path().join("renderD128")).expect("a node");
        // Opened before the watch, and closed once it is set: no open told.
        let before = File::open(&card).expect("opened before");
        #[expect(
            clippy::disallowed_methods,
            reason = "the test's own watch of the card's opens and closes, granted until 03-watchkinds' access watch takes it onto atomos-event-loop's FileWatch (ci/owners.tsv, roadmap M22.622)"
        )]
        let watch = inotify::init(CreateFlags::NONBLOCK).expect("made");
        inotify::add_watch(
            &watch,
            nodes.path(),
            WatchFlags::OPEN | WatchFlags::CLOSE_WRITE | WatchFlags::CLOSE_NOWRITE,
        )
        .expect("watched");
        drop(before);
        drop(File::open(nodes.path().join("renderD128")).expect("the node opened"));
        drop(File::open(&card).expect("a short open"));
        drop(
            File::options()
                .write(true)
                .open(&card)
                .expect("a short open for writing"),
        );
        assert_eq!(
            until_opened(&watch, "card0", &mut Systemd::default()),
            Err(Unreadable::Kernel(Errno::AGAIN))
        );
        // The compositor's open, kept: let go.
        let kept = File::options()
            .read(true)
            .write(true)
            .open(&card)
            .expect("the compositor's");
        assert_eq!(
            until_opened(&watch, "card0", &mut Systemd::default()),
            Ok(())
        );
        drop(kept);
        // The watch as the step sets it, which reads and waits; and a
        // directory that is not there, or a descriptor no watch is.
        let watch = watched(nodes.path()).expect("watched");
        let kept = File::open(&card).expect("opened");
        assert_eq!(
            until_opened(&watch, "card0", &mut Systemd::default()),
            Ok(())
        );
        drop(kept);
        assert!(watched(&nodes.path().join("none")).is_err());
        // As the step lets go: at once where it holds nothing, once the
        // card is open where it holds the node, and with a warning where
        // the opens cannot be watched.
        let unheld = super::Found {
            drawing: Drawing::Software(Software::NoRenderNode),
            hold: None,
        };
        let (priority, message, _) =
            super::let_go(unheld, Err(Errno::NOENT), &card, &mut Systemd::default());
        assert_eq!(
            (priority, message.id),
            (Priority::Info, COMPOSITOR_RENDER_NODE_RELEASED.id)
        );
        let holding = || super::Found {
            drawing: Drawing::Software(Software::NoRenderNode),
            hold: Some(super::Hold {
                _node: File::open(&card).expect("held").into(),
            }),
        };
        let watch = watched(nodes.path()).expect("watched");
        let kept = File::open(&card).expect("the compositor's");
        let (priority, message, line) =
            super::let_go(holding(), Ok(watch), &card, &mut Systemd::default());
        assert_eq!(
            (priority, message.id),
            (Priority::Info, COMPOSITOR_RENDER_NODE_RELEASED.id)
        );
        // The card it waited for.
        assert!(line.contains("card0 is open"), "{line}");
        drop(kept);
        let (priority, message, warned) =
            super::let_go(holding(), Err(Errno::NOENT), &card, &mut Systemd::default());
        assert_eq!(
            (priority, message.id),
            (Priority::Warning, COMPOSITOR_RENDER_NODE_RELEASED_EARLY.id)
        );
        // The cause.
        assert!(
            warned.ends_with(&atomos_error::said(&Errno::NOENT)),
            "{warned}"
        );
        let directory = File::open(nodes.path()).expect("a directory");
        assert_eq!(
            until_opened(&directory, "card0", &mut Systemd::default()),
            Err(Unreadable::Kernel(Errno::ISDIR))
        );
    }
}

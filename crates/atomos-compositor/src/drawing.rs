// SPDX-License-Identifier: GPL-3.0-or-later

//! What the machine draws with -- its GPU, or Mesa's software rasteriser --
//! decided by one function for the compositor and for the units that start
//! with it (the coordinator's ruling of 2026-12-24, block 00-shellinimage).
//!
//! The compositor draws on its card's render node where the GPU has one and
//! Mesa a driver for it; elsewhere -- no render node, as on QEMU's VGA, or
//! one Mesa has no driver for, as virtio-gpu's without 3D -- Mesa's
//! software rasteriser draws. Which of Mesa's rasterisers that is, and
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
//! 2026-12-24). The compositor decides again as it opens its screen, by
//! the same function ([`decided`]), and says a warning naming both where
//! its answer is not the file's.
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

use std::fmt;
use std::fs::File;
use std::io::{self, Write as _};
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use atomos_graphics::{Display, Renderer};
use atomos_journal::Priority;
use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::time::{ClockId, Timespec};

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
    let deadline = Instant::now() + within;
    loop {
        let now = seen();
        if now != Seen::NotYet {
            return now;
        }
        let left = deadline.saturating_duration_since(Instant::now());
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

impl Software {
    /// What the compositor says of it before it draws on its card's own
    /// open, where it says something: a warning where a GPU's node failed.
    #[must_use]
    pub fn said(&self) -> Option<(Priority, String)> {
        match self {
            Self::NoGpu | Self::NoRenderNode => None,
            Self::Unopened { node, error } => Some((
                Priority::Warning,
                format!(
                    "cannot open {}, so draws on the card's own open: {}",
                    node.display(),
                    atomos_error::said(error)
                ),
            )),
            Self::NoDriver { node } => Some((
                Priority::Info,
                format!(
                    "{} has no driver of Mesa's, only the software rasteriser, which draws on \
                     the card's own open",
                    node.display()
                ),
            )),
            Self::Refused { node, error } => Some((
                Priority::Warning,
                format!(
                    "cannot draw on {}, so draws on the card's own open: {}",
                    node.display(),
                    atomos_error::said(error)
                ),
            )),
        }
    }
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
pub enum Drawing {
    /// Its GPU.
    Gpu {
        /// The render node the renderer is made on.
        node: PathBuf,
        /// The renderer made on it.
        renderer: Renderer,
    },
    /// Mesa's software rasteriser, and why.
    Software(Software),
}

impl fmt::Debug for Drawing {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Gpu { node, renderer } => formatter
                .debug_struct("Gpu")
                .field("node", node)
                .field("renderer", &renderer.name())
                .finish(),
            Self::Software(why) => formatter.debug_tuple("Software").field(why).finish(),
        }
    }
}

impl Drawing {
    /// What `atomos-drawing.service` says it found: the GPU and its
    /// renderer, or why the machine draws in software, and the environment
    /// the session's units start with.
    #[must_use]
    pub fn said(&self) -> String {
        match self {
            Self::Gpu { node, renderer } => format!(
                "the machine draws on the GPU, with {} on {}: the session's units start with \
                 no environment of their own",
                renderer.name(),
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

    /// The line a compositor whose environment names Mesa's rasteriser
    /// `told` -- [`MESA_VARIABLE`], as `atomos-drawing.service` set it --
    /// says where its own answer is not that one: a warning naming both.
    #[must_use]
    pub fn differs_from(&self, told: Option<&str>) -> Option<(Priority, String)> {
        let software = matches!(self, Self::Software(_));
        let told_software = told.is_some();
        (software != told_software).then(|| {
            let (unit, own) = if software {
                ("the GPU", "in software")
            } else {
                ("software", "on the GPU")
            };
            (
                Priority::Warning,
                format!(
                    "atomos-drawing.service found the machine drawing with {unit}, so the \
                     shell's parts started for it, but the compositor draws {own}: the next \
                     session starts both as the compositor found it"
                ),
            )
        })
    }
}

/// What the machine draws with: the card `card` (`/dev/dri/card0`)
/// settled ([`settled`], udev's DRM events on `uevents` waited on for
/// `within` at most -- [`AWAITED`] -- and only within [`BOOT_SETTLED`] of
/// the kernel's start, [`left_to_wait`]; where the boot's clock cannot be
/// read, `within` whole), then a renderer made on its render
/// node, a GPU's where it is not Mesa's software rasteriser. The one
/// function the compositor and `atomos-drawing.service` decide by.
#[must_use]
pub fn decided(card: &Path, within: Duration, uevents: Option<&OwnedFd>) -> Drawing {
    let booted = atomos_syscall::time::clock_gettime(ClockId::Boottime)
        .ok()
        .and_then(|now| u64::try_from(now.tv_sec).ok())
        .map_or(Duration::ZERO, Duration::from_secs);
    found(
        (Path::new(SYSFS), Path::new(NODES)),
        card,
        left_to_wait(within, booted),
        uevents,
    )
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
) -> Drawing {
    let (sysfs, nodes) = places;
    let name = card
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default();
    let seen = settled(|| seen(sysfs, name), |left| udev_said(uevents, left), left);
    on_render_node(seen, nodes, made_on)
}

/// A renderer made on the DRM node `node` through GBM, as the compositor
/// draws on it, and whether it is Mesa's software rasteriser.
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
/// ([`made_on`]).
#[must_use]
pub fn on_render_node(
    seen: Seen,
    nodes: &Path,
    made: impl FnOnce(OwnedFd) -> Result<(Renderer, bool), atomos_graphics::Error>,
) -> Drawing {
    let name = match seen {
        Seen::NotYet | Seen::Firmware => return Drawing::Software(Software::NoGpu),
        Seen::NoRenderNode => return Drawing::Software(Software::NoRenderNode),
        Seen::RenderNode(name) => name,
    };
    let node = nodes.join(name);
    let opened = File::options().read(true).write(true).open(&node);
    let opened: OwnedFd = match opened {
        Ok(file) => file.into(),
        Err(error) => return Drawing::Software(Software::Unopened { node, error }),
    };
    match made(opened) {
        Ok((_, true)) => Drawing::Software(Software::NoDriver { node }),
        Ok((renderer, false)) => Drawing::Gpu { node, renderer },
        Err(error) => Drawing::Software(Software::Refused { node, error }),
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

    use super::{
        AWAITED, BOOT_SETTLED, Drawing, FIRMWARE_FRAMEBUFFERS, SOFTWARE, Seen, Software, found,
        left_to_wait, made_on, made_with, on_render_node, render_name, seen, settled, udev_said,
        write_environment,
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

    /// A renderer on Mesa's surfaceless platform, whatever draws it.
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
            found(places, card0, AWAITED, None),
            Drawing::Software(Software::NoGpu)
        ));
        card(
            sysfs.path(),
            "card0",
            "virtio_gpu",
            &["card0", "renderD128"],
        );
        assert!(matches!(
            found(places, card0, AWAITED, None),
            Drawing::Software(Software::Unopened { node, .. }) if node == nodes.path().join("renderD128")
        ));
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
    /// made. Oracle: the compositor's own choice, as `Kms::new` draws.
    #[test]
    fn the_gpu_draws_only_where_mesa_has_its_own_driver_for_the_render_node() {
        let nodes = tempfile::tempdir().expect("a directory");
        let never = |_: OwnedFd| -> Result<(Renderer, bool), atomos_graphics::Error> {
            panic!("no node to make a renderer on")
        };
        for seen in [Seen::NotYet, Seen::Firmware] {
            assert!(matches!(
                on_render_node(seen, nodes.path(), never),
                Drawing::Software(Software::NoGpu)
            ));
        }
        assert!(matches!(
            on_render_node(Seen::NoRenderNode, nodes.path(), never),
            Drawing::Software(Software::NoRenderNode)
        ));
        let node = Seen::RenderNode("renderD128".to_owned());
        assert!(matches!(
            on_render_node(node.clone(), nodes.path(), never),
            Drawing::Software(Software::Unopened { .. })
        ));
        File::create(nodes.path().join("renderD128")).expect("a node");
        assert!(matches!(
            on_render_node(node.clone(), nodes.path(), made_on),
            Drawing::Software(Software::Refused { .. })
        ));
        assert!(matches!(
            on_render_node(node.clone(), nodes.path(), |_| Ok((renderer(), true))),
            Drawing::Software(Software::NoDriver { .. })
        ));
        let drawn = on_render_node(node, nodes.path(), |_| Ok((renderer(), false)));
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
        );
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

    /// Requirement: the compositor says a warning naming both answers
    /// where its own is not the one the session's units were started for,
    /// and nothing where they agree. Technique: decision table of its
    /// answer and its environment. Oracle: the ruling's "one warning
    /// naming both".
    #[test]
    fn a_compositor_whose_answer_is_not_the_file_s_says_both() {
        let software = Drawing::Software(Software::NoRenderNode);
        assert_eq!(software.differs_from(Some("softpipe")), None);
        let (priority, line) = software.differs_from(None).expect("a warning");
        assert_eq!(priority, Priority::Warning);
        assert!(
            line.contains("with the GPU") && line.contains("draws in software"),
            "{line}"
        );
        let nodes = tempfile::tempdir().expect("a directory");
        File::create(nodes.path().join("renderD128")).expect("a node");
        let gpu = on_render_node(
            Seen::RenderNode("renderD128".to_owned()),
            nodes.path(),
            |_| Ok((renderer(), false)),
        );
        assert_eq!(gpu.differs_from(None), None);
        let (_, line) = gpu.differs_from(Some("softpipe")).expect("a warning");
        assert!(
            line.contains("with software") && line.contains("draws on the GPU"),
            "{line}"
        );
    }

    /// Requirement: `atomos-drawing.service` says what it found -- the GPU
    /// with its renderer and node, or software with its reason -- and the
    /// environment the units start with. Technique: both variants.
    /// Oracle: the environments of [`SOFTWARE`] and none.
    #[test]
    fn what_was_found_is_said_with_the_units_environment() {
        let gpu = Drawing::Gpu {
            node: Path::new("/dev/dri/renderD128").to_path_buf(),
            renderer: renderer(),
        };
        assert_eq!(
            gpu.said(),
            format!(
                "the machine draws on the GPU, with {} on /dev/dri/renderD128: the session's \
                 units start with no environment of their own",
                renderer().name()
            )
        );
        assert_eq!(
            Drawing::Software(Software::NoRenderNode).said(),
            "the machine draws in software, as the GPU has no render node: the session's units \
             start with GALLIUM_DRIVER=softpipe and GSK_RENDERER=cairo"
        );
    }

    /// Requirement: each reason for drawing in software is said in words,
    /// a warning where a GPU's node failed. Technique: every variant.
    /// Oracle: the compositor's lines before this function moved here.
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
        let said: Vec<_> = reasons.iter().map(Software::said).collect();
        assert_eq!(said[0], None);
        assert_eq!(said[1], None);
        assert!(
            matches!(&said[2], Some((Priority::Warning, line)) if line.starts_with("cannot open /dev/dri/renderD128"))
        );
        assert!(
            matches!(&said[3], Some((Priority::Info, line)) if line.contains("no driver of Mesa's"))
        );
        assert!(
            matches!(&said[4], Some((Priority::Warning, line)) if line.starts_with("cannot draw on /dev/dri/renderD128"))
        );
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
}

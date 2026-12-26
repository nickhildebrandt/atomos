// SPDX-License-Identifier: Apache-2.0

//! The compositor serving a desktop machine's screen (roadmap M12.1): its
//! entry that it serves, known by its identity and its fields, and what it
//! said of its clients' buffers and of its frames' fences, read by root
//! once the machine's claims are told; the time from the kernel's start to
//! it, as a watch from power-on reads it on the console; and the first
//! app's window after it.

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::path::Path;
use std::time::{Duration, Instant};

use atomos_journal::message::compositor::{
    COMPOSITOR_DMABUF_NOT_SERVED, COMPOSITOR_DMABUF_SERVED, COMPOSITOR_FRAMES_TIMED_BY_FENCES,
    COMPOSITOR_SERVING, OUTPUT, OUTPUT_SIZE, SOCKET,
};
use atomos_palette::BACKGROUND;
use atomos_testkit::qemu::{Machine, Watched, plain};
use atomos_testkit::timeout::Timeout;

use super::booted::tail;
use super::compositor::{self, CompositorEntry};
use super::desktop::SCREEN;

/// Whether the compositor's `entry` is its entry that it serves
/// ([`COMPOSITOR_SERVING`]) on the machine's screen, by its fields: its
/// socket `wayland-1`, and the one monitor, `Virtual-1`, at the screen's
/// size ([`SCREEN`]).
pub(crate) fn serves_the_screen(entry: &CompositorEntry) -> bool {
    let size = format!("{}x{}", SCREEN.0, SCREEN.1);
    entry.is(&COMPOSITOR_SERVING)
        && entry.field(&SOCKET) == ["wayland-1"]
        && entry.field(&OUTPUT) == ["Virtual-1"]
        && entry.field(&OUTPUT_SIZE) == [size.as_str()]
}

/// The compositor's entry of DMA-BUF buffers, served or not
/// ([`COMPOSITOR_DMABUF_SERVED`], [`COMPOSITOR_DMABUF_NOT_SERVED`]), read
/// by root through `port` with `root`'s key: its message's name and its
/// text -- what it serves clients' buffers of, and on which device.
pub(crate) fn dmabuf_line(port: u16, root: &Path) -> (&'static str, String) {
    let entries = compositor::read_by_root(
        port,
        root,
        &[&COMPOSITOR_DMABUF_SERVED, &COMPOSITOR_DMABUF_NOT_SERVED],
    )
    .unwrap_or_else(|| panic!("the compositor's journal could not be read"));
    let said = [&COMPOSITOR_DMABUF_SERVED, &COMPOSITOR_DMABUF_NOT_SERVED]
        .into_iter()
        .find_map(|message| {
            Some((
                message.name,
                compositor::first(&entries, message)?.text.clone(),
            ))
        })
        .unwrap_or_else(|| panic!("the compositor said nothing of DMA-BUF buffers"));
    println!("the compositor said: [{}] {}", said.0, said.1);
    said
}

/// The monitor of the machine's screen, which the compositor names in its
/// entry that its frames there are timed by their buffers' fences.
const MONITOR: &str = "Virtual-1";

/// Holds that the compositor said its frames on the machine's screen are
/// timed by the fences of their buffers ([`COMPOSITOR_FRAMES_TIMED_BY_FENCES`],
/// naming [`MONITOR`]), read by root through `port` with `root`'s key:
/// each frame's buffer handed over its writers' fences at its commit, and
/// its flip read when they signalled -- on bochs-drm, whose buffers the
/// processor draws, the kernel's stub fence, signalled before the commit.
pub(crate) fn timed_by_fences(port: u16, root: &Path) {
    let entries = compositor::read_by_root(port, root, &[&COMPOSITOR_FRAMES_TIMED_BY_FENCES])
        .unwrap_or_else(|| panic!("the compositor's journal could not be read"));
    let entry = entries
        .iter()
        .find(|entry| entry.text.contains(MONITOR))
        .unwrap_or_else(|| {
            panic!(
                "the compositor did not say its frames are timed by their buffers' fences: \
                 {entries:?}"
            )
        });
    println!(
        "[{}] {}",
        COMPOSITOR_FRAMES_TIMED_BY_FENCES.name, entry.text
    );
}

/// Waits until the compositor says it serves on the machine's screen --
/// first a line of its on the console, which journald forwards after the
/// program's name ([`compositor::ON_THE_CONSOLE`]), so that the boot
/// measured is asked nothing over SSH before the compositor started; then
/// its entry of [`COMPOSITOR_SERVING`] with the screen's fields
/// ([`serves_the_screen`]), read by root through `port` with `root`'s key
/// ([`compositor::awaited`]), which proves its identity -- the console
/// carries no field (decision 0256, amended 2026-12-26) -- and
/// answers when it said so, by the clock since the boot: the time from the
/// kernel's start to the desktop's, as the journal stamps the entry. That time is what a person waits, measured on a quiet machine
/// reserved for it (measurement 0208), never held to a bound on a machine
/// the test shares (CONTRIBUTING.md §5d rule 45): the wait ends only a boot
/// that hangs, at its liveness bound, `Timeout::Boot`, saying the guest's
/// whole journal as its console carried it.
pub(crate) fn served(machine: &Machine, port: u16, root: &Path) -> Duration {
    let serving = |entries: &[CompositorEntry]| {
        entries
            .iter()
            .find(|entry| serves_the_screen(entry))
            .and_then(CompositorEntry::at)
    };
    let _said = machine.waiting_for(
        "a line of the compositor's on the console",
        Timeout::Boot.duration(),
        |said| plain(said).contains(compositor::ON_THE_CONSOLE),
    );
    let entries = compositor::awaited(
        machine,
        (port, root),
        &[&COMPOSITOR_SERVING],
        Timeout::Boot.duration(),
        |entries| serving(entries).is_some(),
    );
    serving(&entries).unwrap_or_else(|| {
        panic!(
            "the compositor never served on the screen\n{}",
            tail(&plain(&machine.said()))
        )
    })
}

/// What the compositor says once it serves on the machine's screen: the
/// text of its entry of [`COMPOSITOR_SERVING`] as the console carries it,
/// after the program's name. The console carries no field and no identity
/// (decision 0256, amended 2026-12-26), so a watch from power-on, which
/// reads nothing over SSH before the machine's claims are told
/// ([`PoweredOn`](atomos_testkit::qemu::PoweredOn)), knows the entry by
/// these words alone.
pub(crate) const SERVING: &str = "serving wayland-1 on Virtual-1, 1280x800";

/// [`served`] as the machine is watched from power-on ([`Watched`]),
/// before its claims are told: by the compositor's line on the console
/// ([`SERVING`]), stamped by the kernel's clock as journald forwards it --
/// the time from the kernel's start to the desktop's, measured on a quiet
/// machine (measurement 0208), never held to a bound on a machine the test
/// shares; the wait ends only a boot that hangs, at `Timeout::Boot`.
pub(crate) fn served_as_watched(machine: Watched<'_>) -> Duration {
    atomos_testkit::timed::reached(|| machine.said(), SERVING, Timeout::Boot).unwrap_or_else(
        |unreached| {
            panic!(
                "the compositor never served on the screen: {}",
                atomos_error::said(&*unreached)
            )
        },
    )
}

/// Waits, once the compositor serves -- `served`, by the kernel's clock
/// ([`served_as_watched`]) -- until the first app's window is on the screen, and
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
    machine: Watched<'_>,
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

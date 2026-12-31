// SPDX-License-Identifier: Apache-2.0

//! The compositor serving a desktop machine's screen (roadmap M12.1): its
//! entry that it serves, known by its identity and its fields, and what it
//! said of its clients' buffers and of its frames' fences, read by root
//! once the machine's claims are told; the time from the kernel's start to
//! it, as a watch from power-on reads it on the console.

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::path::Path;
use std::time::Duration;

use atomos_journal::message::compositor::{
    COMPOSITOR_DMABUF_NOT_SERVED, COMPOSITOR_DMABUF_SERVED, COMPOSITOR_DRAWING_DIFFERS,
    COMPOSITOR_DRAWS_IN_SOFTWARE, COMPOSITOR_DRAWS_ON_THE_GPU, COMPOSITOR_FRAMES_TIMED_BY_FENCES,
    COMPOSITOR_SERVING, NODE, OUTPUT, OUTPUT_SIZE, RENDERER, SOCKET,
};
use atomos_testkit::qemu::{Machine, Watched, plain};
use atomos_testkit::timeout::Timeout;

use super::booted::tail;
use super::compositor::{self, CompositorEntry, Listing};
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

/// The render node of the card the compositor draws on ([`CARD`]), as
/// the machine's kernel numbers it -- `226:128` -- read by root through
/// `port` with `root`'s key from the card's device in sysfs: the device a
/// compositor that serves DMA-BUF buffers tells its clients to draw on.
pub(crate) fn the_card_s_render_node(port: u16, root: &Path) -> String {
    let said = super::pooled::as_root(
        port,
        root,
        "cat /sys/class/drm/card0/device/drm/renderD*/dev",
    );
    let numbers: Vec<&str> = said
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    assert_eq!(numbers.len(), 1, "the card's render nodes: {said:?}");
    numbers[0].to_owned()
}

/// Holds that the compositor serves DMA-BUF buffers at linux-dmabuf's
/// version 5 and tells its clients the render node of the card it draws
/// on, as the machine's kernel numbers it ([`the_card_s_render_node`]),
/// read by root through `port` with `root`'s key.
pub(crate) fn clients_told_the_card_s_render_node(port: u16, root: &Path) {
    let node = the_card_s_render_node(port, root);
    let (served_or_not, dmabuf) = dmabuf_line(port, root);
    assert!(
        served_or_not == COMPOSITOR_DMABUF_SERVED.name
            && dmabuf.contains("(zwp_linux_dmabuf_v1 version 5)")
            && dmabuf.ends_with(&format!(
                " formats and modifiers, clients told the DRM device {node}"
            )),
        "the card's render node is {node}: [{served_or_not}] {dmabuf}"
    );
}

/// The card the compositor draws on, on a QEMU machine: the one logind
/// hands it, the one path for every GPU -- whichever renderer Mesa has for
/// it, which the machine's kind decides (decision 0293's amendment of
/// 2026-12-28).
const CARD: &str = "/dev/dri/card0";

/// The renderer Mesa names on a virtio GPU that draws in 3D: its virgl
/// driver, followed by the host's renderer in brackets
/// (`src/gallium/drivers/virgl/virgl_screen.c`, `virgl_get_name`).
pub(crate) const VIRGL: &str = "virgl (";

/// Holds that the compositor drew on the card logind handed it, on the
/// GPU, read by root through `port` with `root`'s key: each of its entries
/// of what draws its frames is [`COMPOSITOR_DRAWS_ON_THE_GPU`] -- never
/// [`COMPOSITOR_DRAWS_IN_SOFTWARE`], as the machine's card draws in 3D --
/// naming [`CARD`] in its field [`NODE`] and Mesa's virgl driver
/// ([`VIRGL`]) in [`RENDERER`]; and that it drew as the drawing unit found
/// the machine drawing -- the units the session started for it agree with
/// the renderer on the card, so no entry of [`COMPOSITOR_DRAWING_DIFFERS`]
/// names both. The renderer, the drawer of the machine's frames, is said
/// once.
pub(crate) fn drawn_on_the_card(port: u16, root: &Path) {
    let entries = compositor::read_by_root(
        port,
        root,
        &[
            &COMPOSITOR_DRAWS_ON_THE_GPU,
            &COMPOSITOR_DRAWS_IN_SOFTWARE,
            &COMPOSITOR_DRAWING_DIFFERS,
        ],
    )
    .unwrap_or_else(|| panic!("the compositor's journal could not be read"));
    let drawn: Vec<&CompositorEntry> = entries
        .iter()
        .filter(|entry| entry.is(&COMPOSITOR_DRAWS_ON_THE_GPU))
        .collect();
    assert!(
        !drawn.is_empty(),
        "the compositor did not say it draws on the GPU: {}",
        Listing(&entries)
    );
    assert!(
        compositor::of(&entries, &COMPOSITOR_DRAWS_IN_SOFTWARE).is_empty(),
        "the compositor drew in software on a card that draws in 3D: {}",
        Listing(&entries)
    );
    let mut renderers = Vec::new();
    for entry in drawn {
        println!("the compositor said: [{}] {}", entry.name(), entry.text);
        assert_eq!(
            entry.field(&NODE),
            [CARD],
            "not drawn on the card: {}",
            Listing(&entries)
        );
        let renderer = entry.field(&RENDERER).concat();
        assert!(
            renderer.starts_with(VIRGL),
            "not drawn by Mesa's virgl driver: {renderer:?} in {}",
            Listing(&entries)
        );
        renderers.push(renderer);
    }
    renderers.dedup();
    assert_eq!(
        renderers.len(),
        1,
        "the compositor named more than one renderer: {renderers:?}"
    );
    let otherwise = compositor::of(&entries, &COMPOSITOR_DRAWING_DIFFERS);
    assert!(
        otherwise.is_empty(),
        "the compositor drew otherwise than its units were started for: {}",
        Listing(&entries)
    );
    println!("the machine's frames are drawn by {}", renderers.concat());
}

/// The monitor of the machine's screen, which the compositor names in its
/// entry that its frames there are timed by their buffers' fences.
const MONITOR: &str = "Virtual-1";

/// Holds that the compositor said its frames on the machine's screen are
/// timed by the fences of their buffers ([`COMPOSITOR_FRAMES_TIMED_BY_FENCES`],
/// naming [`MONITOR`]), read by root through `port` with `root`'s key:
/// each frame's buffer handed over its writers' fences at its commit, and
/// its flip read when they signalled -- on virtio-gpu, the fences of the
/// virgl commands that drew it, signalled as QEMU's virglrenderer finished
/// them on the host.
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
/// these words alone: its socket, its one monitor, and the mode the
/// machine's card was told to offer it ([`SCREEN`]).
pub(crate) fn serving() -> String {
    format!("serving wayland-1 on Virtual-1, {}x{}", SCREEN.0, SCREEN.1)
}

/// [`served`] as the machine is watched from power-on ([`Watched`]),
/// before its claims are told: by the compositor's line on the console
/// ([`serving`]), stamped by the kernel's clock as journald forwards it --
/// the time from the kernel's start to the desktop's, measured on a quiet
/// machine (measurement 0208), never held to a bound on a machine the test
/// shares; the wait ends only a boot that hangs, at `Timeout::Boot`.
pub(crate) fn served_as_watched(machine: Watched<'_>) -> Duration {
    atomos_testkit::timed::reached(
        || machine.said().console().to_owned(),
        &serving(),
        Timeout::Boot,
    )
    .unwrap_or_else(|unreached| {
        panic!(
            "the compositor never served on the screen: {}",
            atomos_error::said(&*unreached)
        )
    })
}

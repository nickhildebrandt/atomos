// SPDX-License-Identifier: Apache-2.0

//! The compositor started headless: on a virtio GPU without 3D it names the
//! render node a software rasteriser draws on and tells its clients none
//! (decision 0113's GR-21, roadmap M22.467) -- what the desktop session's
//! test on the monitors' machine, which draws in software, asks of it; on
//! a virtio GPU that draws in 3D it is drawn by Mesa's virgl driver on the
//! GPU's render node and tells its clients that node -- what the test of
//! the GPU that keeps its buffer asks.

use std::path::Path;

use crate::acceptance::booted::tail;
use crate::acceptance::login::logged_in_as;

/// What root runs to start the compositor headless as a unit of its own,
/// which systemd counts started once the compositor told it it serves
/// (`Type=notify`), and to read what it said -- the journal synchronised
/// first, so that every line it said before is there -- before it is
/// stopped.
const HEADLESS: &str = "systemd-run --quiet --collect --unit=atomos-test-headless \
    --property=Type=notify --property=RuntimeDirectory=atomos-test-headless \
    /usr/lib/atomos/atomos-compositor --headless; journalctl --sync; \
    journalctl --boot --output=cat --no-pager --unit=atomos-test-headless; \
    systemctl stop atomos-test-headless";

/// That the compositor started headless on `port`'s machine, whose virtio
/// GPU without 3D has a render node Mesa has no driver for -- so Mesa would
/// draw that device's display with its software rasteriser (`kms_swrast`),
/// and `atomos-graphics` refuses the device for it and takes Mesa's
/// software device, which names no render node -- tells its clients none
/// (decision 0113's GR-25, roadmap M22.467 and M22.788): its line names
/// the software rasteriser and no render node, and its DMA-BUF buffers are
/// served at the version without feedback, on no DRM device. Root runs it,
/// by `root`'s key.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
pub(crate) fn the_headless_compositor_tells_no_node_a_software_rasteriser_draws_on(
    port: u16,
    root: &Path,
) {
    let (_, said) = logged_in_as("root", port, root, HEADLESS);
    let drawn = said
        .lines()
        .find(|line| line.starts_with("the headless screen is drawn by "))
        .unwrap_or_else(|| {
            panic!(
                "the headless compositor did not say what draws it:\n{}",
                tail(&said)
            )
        });
    println!("the headless compositor said: {drawn}");
    assert!(
        ["llvmpipe", "softpipe"]
            .iter()
            .any(|software| drawn.starts_with(&format!("the headless screen is drawn by {software}")))
            && !drawn.contains(" on /dev/dri/")
            && drawn.contains(
                ", and names its clients no render node: the display's device names no DRM render node "
            ),
        "{drawn}"
    );
    let dmabuf = headless_dmabuf_line(&said);
    assert!(
        dmabuf.starts_with("DMA-BUF buffers are served (zwp_linux_dmabuf_v1 version 3): ")
            && dmabuf.ends_with(", on no DRM device, so clients draw in software"),
        "{dmabuf}"
    );
}

/// That the compositor started headless on `port`'s machine, whose virtio
/// GPU draws in 3D, is drawn by Mesa's virgl driver
/// ([`crate::acceptance::desktop_served::VIRGL`]) on the GPU's render node
/// and tells its clients that node, `226:128` (roadmap M22.467): its line
/// names the node and no refusal of it, and its DMA-BUF buffers are served
/// on it. Root runs it, by `root`'s key.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
pub(crate) fn the_headless_compositor_tells_the_node_its_gpu_draws_on(port: u16, root: &Path) {
    let (_, said) = logged_in_as("root", port, root, HEADLESS);
    let drawn = said
        .lines()
        .find(|line| line.starts_with("the headless screen is drawn by "))
        .unwrap_or_else(|| {
            panic!(
                "the headless compositor did not say what draws it:\n{}",
                tail(&said)
            )
        });
    println!("the headless compositor said: {drawn}");
    let virgl = format!(
        "the headless screen is drawn by {}",
        crate::acceptance::desktop_served::VIRGL
    );
    assert!(
        drawn.starts_with(&virgl)
            && drawn.contains(" on /dev/dri/renderD128")
            && !drawn.contains("names its clients no render node"),
        "{drawn}"
    );
    let dmabuf = headless_dmabuf_line(&said);
    assert!(
        dmabuf.starts_with("DMA-BUF buffers are served (zwp_linux_dmabuf_v1 version ")
            && dmabuf.ends_with(", clients told the DRM device 226:128"),
        "{dmabuf}"
    );
}

/// What the headless compositor's unit's lines `said` say of DMA-BUF
/// buffers: the line from [`HEADLESS_DMABUF`] on, what it serves clients'
/// buffers of and on which device.
fn headless_dmabuf_line(said: &str) -> String {
    said.lines()
        .find_map(|line| line.split_once(HEADLESS_DMABUF))
        .map_or_else(
            || {
                panic!(
                    "the headless compositor said nothing of DMA-BUF buffers\n{}",
                    tail(said)
                )
            },
            |(_, rest)| format!("{HEADLESS_DMABUF}{rest}"),
        )
}

/// How the compositor's line of DMA-BUF buffers begins, served or not.
const HEADLESS_DMABUF: &str = "DMA-BUF buffers are";

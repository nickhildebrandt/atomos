// SPDX-License-Identifier: Apache-2.0

//! linux-dmabuf, driven from a client's side (§7: every parser boundary;
//! roadmap M22.5, archreview-r21 R21-11): `zwp_linux_dmabuf_v1`'s params
//! objects, their planes added with descriptors of any kind -- a DMA-BUF of
//! a page where the machine offers `/dev/udmabuf` (a sealed memory file
//! where it does not), a memory file, a socket, a pipe -- at any index,
//! offset, stride and modifier, and buffers made of them, at once or told,
//! at any size, format and flags, and the feedback objects -- each request
//! well framed on an object the client holds but with arguments of any
//! value, read from the input by `atomos_wayland_harness::wire`; and between
//! them the reference compositor's acts, among them the importer's verdict
//! moved on round -- imported, refused with why, none imported at all -- the
//! stand-in for a renderer's importer, whose verdict is the input's.
//!
//! Whatever they are, every request is served or ends the client with a
//! protocol error of an interface it holds -- never a panic --, and a second
//! client of the display is still served. And the descriptors: **what the
//! client has the compositor keep is at most its bound**
//! (`atomos_wayland_server::bounds`' `DESCRIPTORS`, by the compositor's
//! ledger and by the process's own table, there with what is queued for the
//! client, `OUTGOING_DESCRIPTORS`), and **once it hangs up, the process's
//! own table** (`/proc/self/fd`, never the machine's) **is where it stood
//! before the input, but for the client's connection**: every plane, pool
//! and descriptor it handed over is closed (archreview-r38 R38-8, W2-1).
//!
//! Its seeds are a buffer of one DMA-BUF plane made at once and imported;
//! the same refused by the importer, and not imported at all; one made and
//! told `created`; and the default feedback asked for.
//!
//! Checksums: none.

use atomos_wayland::access::Access;
use atomos_wayland_harness::wire::{Driver, Ending};
use atomos_wayland_server::bounds::{DESCRIPTORS, OUTGOING_DESCRIPTORS};

/// The interfaces the target's client holds or makes.
const HELD: [&str; 7] = [
    "wl_compositor",
    "wl_surface",
    "wl_buffer",
    "zwp_linux_dmabuf_v1",
    "zwp_linux_buffer_params_v1",
    "zwp_linux_dmabuf_feedback_v1",
    "wl_callback",
];

/// The descriptors the process has open, from its own table.
fn open_descriptors() -> usize {
    atomos_testkit::descriptors::open().expect("the process's own table")
}

/// One run.
fn exercise(data: &[u8]) {
    let mut driver = Driver::new(Access::Public, &["wl_compositor", "zwp_linux_dmabuf_v1"])
        .expect("the harness");
    let before = open_descriptors();
    match driver.run(data) {
        Ending::Served | Ending::Ended(None) => {}
        Ending::Ended(Some((interface, _code))) => {
            assert!(
                HELD.contains(&interface.as_str()) || interface == "wl_display",
                "an error of {interface}, which the client never held"
            );
        }
    }
    let client = driver.client().id();
    let kept = driver.harness().descriptors.held(&client);
    assert!(
        kept <= DESCRIPTORS,
        "the compositor keeps {kept} descriptors of one client"
    );
    // And the same read from the process's own table, not from the ledger
    // that bound is kept by: at most that bound, what the compositor has
    // queued for the client, and its two ends of the connection.
    let open = open_descriptors().saturating_sub(before);
    assert!(
        open <= DESCRIPTORS + OUTGOING_DESCRIPTORS + 2,
        "the process holds {open} descriptors more for one client"
    );
    assert!(driver.is_still_serving(), "a second client was not served");
    driver.hang_up();
    assert_eq!(
        driver.harness().descriptors.held(&client),
        0,
        "a client that hung up has the compositor keep descriptors"
    );
    // The compositor's end of the client's connection, and nothing else.
    assert_eq!(
        open_descriptors(),
        before - 1,
        "a client that hung up left descriptors open"
    );
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}

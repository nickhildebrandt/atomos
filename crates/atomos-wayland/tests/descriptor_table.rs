// SPDX-License-Identifier: Apache-2.0

//! A client that floods the compositor with pools and DMA-BUF planes is
//! ended by its bound, `quota::DESCRIPTORS`, before the process's table of
//! descriptors fills, and another client is served and drawn throughout
//! (rules R22.33). The process's limit is lowered to what the bound needs
//! and a little more, so that a flood the bound did not end would fill the
//! table and the other client's pool would arrive without its descriptor:
//! a target of its own, as the limit is the process's and cargo runs a
//! target's tests as threads of one.

mod common;

use std::os::fd::AsFd;

use atomos_syscall_process::limit::{Resource, Rlimit, getrlimit, setrlimit};
use atomos_wayland::descriptors::EXHAUSTED;
use atomos_wayland::linux_dmabuf::DMABUF_VERSION;
use atomos_wayland::quota;
use atomos_wayland_protocols::linux_dmabuf::client::zwp_linux_dmabuf_v1::ZwpLinuxDmabufV1;

use common::{World, memory, udmabuf_page};

/// `wl_display.error.no_memory`.
const NO_MEMORY: u32 = 2;

/// Descriptors the flood sends between two looks at the other client:
/// pools and planes in turn.
const BURST: usize = 32;

/// Room above the bound for what the test's own two clients and the
/// protocol's backend open while the flood is read: the other client's
/// pools, the descriptors a read takes in before its messages are
/// dispatched (at most 28), and the client side's queues.
const ROOM: u64 = 96;

/// The descriptors this process has open now.
fn open_in_the_table() -> u64 {
    let count = std::fs::read_dir("/proc/self/fd")
        .expect("the process's descriptors")
        .count();
    u64::try_from(count).expect("a count")
}

/// Verifies: R22.33. Technique: boundary, fault-injection. Oracle: specification.
#[test]
fn a_flood_of_pools_and_planes_ends_at_its_bound_before_the_table_fills() {
    let mut world = World::new();
    let dmabuf: ZwpLinuxDmabufV1 = world.bind(DMABUF_VERSION);
    let page = udmabuf_page();
    let file = memory(64);
    let mut neighbour = world.neighbour();
    world.assert_neighbour_drawn(&mut neighbour);
    // The table: what is open now, the flood's bound, and the room.
    let bound = u64::try_from(quota::DESCRIPTORS).expect("a count");
    let limit = open_in_the_table() + bound + ROOM;
    let was = getrlimit(Resource::Nofile).expect("the limit");
    setrlimit(
        Resource::Nofile,
        Rlimit {
            current: Some(limit),
            maximum: was.maximum,
        },
    )
    .expect("the descriptor limit lowered");
    // Twice the bound: a flood no bound ended would take the whole table.
    let mut highest = 0;
    let mut sent = 0;
    let mut pools = Vec::new();
    let mut params = Vec::new();
    while sent < 2 * quota::DESCRIPTORS && world.connection.protocol_error().is_none() {
        for _ in 0..BURST / 2 {
            pools.push(world.shm.create_pool(file.as_fd(), 64, &world.queue(), ()));
            let one = dmabuf.create_params(&world.queue(), ());
            one.add(page.as_fd(), 0, 0, 16, 0, 0);
            params.push(one);
        }
        sent += BURST;
        world.pump();
        highest = highest.max(open_in_the_table());
        // The other client is served throughout: its pool arrives with its
        // descriptor, and its surface is drawn.
        world.assert_neighbour_drawn(&mut neighbour);
        highest = highest.max(open_in_the_table());
    }
    assert_eq!(world.assert_refused("wl_display", NO_MEMORY), EXHAUSTED);
    assert!(
        sent <= quota::DESCRIPTORS + BURST,
        "ended within a burst of its bound, after {sent}"
    );
    assert!(highest < limit, "{highest} of {limit} open at the most");
    world.assert_neighbour_drawn(&mut neighbour);
    world.assert_neighbour_served(&mut neighbour);
}

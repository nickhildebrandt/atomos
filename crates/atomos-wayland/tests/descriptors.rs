// SPDX-License-Identifier: Apache-2.0

//! The descriptors a client has the compositor keep, over the wire: its
//! `wl_shm` pools' files and its DMA-BUF planes, counted together against
//! one bound, `quota::DESCRIPTORS` (rules R22.33): a client at the bound is
//! served, one more of either kind ends it alone with `wl_display.no_memory`,
//! and another client goes on making pools and surfaces and being drawn.
//! Each kept descriptor gives its place back with the object that keeps it.

mod common;

use std::os::fd::AsFd;

use atomos_wayland::descriptors::EXHAUSTED;
use atomos_wayland::linux_dmabuf::DMABUF_VERSION;
use atomos_wayland::quota;
use atomos_wayland_harness::AR24;
use atomos_wayland_protocols::linux_dmabuf::client::zwp_linux_buffer_params_v1::{
    Flags, ZwpLinuxBufferParamsV1,
};
use atomos_wayland_protocols::linux_dmabuf::client::zwp_linux_dmabuf_v1::ZwpLinuxDmabufV1;
use wayland_client::protocol::wl_shm;
use wayland_client::protocol::wl_shm_pool::WlShmPool;

use common::{World, memory, udmabuf_page};

/// `wl_display.error.no_memory`.
const NO_MEMORY: u32 = 2;

/// Planes added to each params object: all four a buffer may have.
const PLANES: usize = 4;

/// What ends the client at its bound: one descriptor more of either kind.
#[derive(Debug, Clone, Copy)]
enum Last {
    Pool,
    Plane,
}

/// `fd` added as plane `index` of `params`, 16 bytes a row.
fn add_plane(params: &ZwpLinuxBufferParamsV1, fd: &impl AsFd, index: usize) {
    let index = u32::try_from(index).expect("a plane's index");
    params.add(fd.as_fd(), index, 0, 16, 0, 0);
}

/// The client of `world` at its bound: half of it in pools, half in DMA-BUF
/// planes, four to a params object. Returns what keeps them.
fn at_the_bound(
    world: &mut World,
    dmabuf: &ZwpLinuxDmabufV1,
    page: &impl AsFd,
) -> (Vec<WlShmPool>, Vec<ZwpLinuxBufferParamsV1>) {
    let file = memory(64);
    let pools: Vec<WlShmPool> = (0..quota::DESCRIPTORS / 2)
        .map(|_| world.shm.create_pool(file.as_fd(), 64, &world.queue(), ()))
        .collect();
    let params: Vec<ZwpLinuxBufferParamsV1> = (0..quota::DESCRIPTORS / 2 / PLANES)
        .map(|_| {
            let params = dmabuf.create_params(&world.queue(), ());
            for index in 0..PLANES {
                add_plane(&params, page, index);
            }
            params
        })
        .collect();
    world.pump();
    (pools, params)
}

/// Verifies: R22.33. Technique: boundary, combinatorial. Oracle: specification.
#[test]
fn pools_and_planes_count_together_and_one_past_the_bound_ends_its_client_alone() {
    for last in [Last::Pool, Last::Plane] {
        let mut world = World::new();
        let dmabuf: ZwpLinuxDmabufV1 = world.bind(DMABUF_VERSION);
        let page = udmabuf_page();
        let (_pools, _params) = at_the_bound(&mut world, &dmabuf, &page);
        // At the bound, served.
        world.assert_served();
        let client = world.client.id();
        assert_eq!(world.server.descriptors.held(&client), quota::DESCRIPTORS);
        let mut neighbour = world.neighbour();
        // One more, of either kind, ends it.
        match last {
            Last::Pool => {
                let file = memory(64);
                let _pool = world.shm.create_pool(file.as_fd(), 64, &world.queue(), ());
            }
            Last::Plane => {
                let one = dmabuf.create_params(&world.queue(), ());
                add_plane(&one, &page, 0);
            }
        }
        let message = world.assert_refused("wl_display", NO_MEMORY);
        assert_eq!(message, format!("wl_display#1: {EXHAUSTED}"), "{last:?}");
        // Its objects destroyed, it keeps none; the other client is served
        // and drawn, its pool counted as its own.
        world.assert_neighbour_drawn(&mut neighbour);
        world.assert_neighbour_served(&mut neighbour);
        assert_eq!(world.server.descriptors.held(&client), 0, "{last:?}");
        assert_eq!(world.server.descriptors.held(&neighbour.client.id()), 1);
    }
}

/// Verifies: R22.33. Technique: state-transition. Oracle: specification.
#[test]
fn each_kept_descriptor_goes_back_with_the_object_that_keeps_it() {
    let mut world = World::new();
    let dmabuf: ZwpLinuxDmabufV1 = world.bind(DMABUF_VERSION);
    let page = udmabuf_page();
    let (mut pools, mut params) = at_the_bound(&mut world, &dmabuf, &page);
    let client = world.client.id();
    let held = |world: &World| world.server.descriptors.held(&client);
    assert_eq!(held(&world), quota::DESCRIPTORS);
    // A params object destroyed gives its planes back.
    params.pop().expect("a params object").destroy();
    world.pump();
    assert_eq!(held(&world), quota::DESCRIPTORS - PLANES);
    // A buffer made of planes keeps them; destroyed, it gives them back.
    let made = dmabuf.create_params(&world.queue(), ());
    add_plane(&made, &page, 0);
    let dmabuf_buffer = made.create_immed(4, 1, AR24, Flags::empty(), &world.queue(), ());
    made.destroy();
    world.pump();
    assert_eq!(held(&world), quota::DESCRIPTORS - PLANES + 1);
    dmabuf_buffer.destroy();
    world.pump();
    assert_eq!(held(&world), quota::DESCRIPTORS - PLANES);
    // A pool destroyed while a buffer of it lives keeps its file until the
    // buffer goes.
    let pool = pools.pop().expect("a pool");
    let buffer = pool.create_buffer(0, 4, 4, 16, wl_shm::Format::Xrgb8888, &world.queue(), ());
    pool.destroy();
    world.pump();
    assert_eq!(held(&world), quota::DESCRIPTORS - PLANES);
    buffer.destroy();
    world.pump();
    assert_eq!(held(&world), quota::DESCRIPTORS - PLANES - 1);
    // The places given back are taken again, up to the bound and no
    // further: the count is the client's descriptors as they are now.
    let file = memory(64);
    let _again: Vec<WlShmPool> = (0..=PLANES)
        .map(|_| world.shm.create_pool(file.as_fd(), 64, &world.queue(), ()))
        .collect();
    world.assert_served();
    assert_eq!(held(&world), quota::DESCRIPTORS);
    let _past = world.shm.create_pool(file.as_fd(), 64, &world.queue(), ());
    assert_eq!(
        world.assert_refused("wl_display", NO_MEMORY),
        format!("wl_display#1: {EXHAUSTED}")
    );
}

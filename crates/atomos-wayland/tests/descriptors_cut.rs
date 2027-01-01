// SPDX-License-Identifier: Apache-2.0

//! A receive the kernel truncated -- the compositor's table of descriptors
//! full, the descriptors that did not fit closed by the kernel
//! (`MSG_CTRUNC`) -- is never served as if whole: its client is ended with
//! `wl_display.error` `implementation`, which names it, and another
//! client's pool and surface are made once the descriptors the ended client
//! held are closed (rules R22.32, R22.33). The process's limit is lowered
//! below the descriptor bound, so that the table fills before the bound is
//! reached: a target of its own, as the limit is the process's and cargo
//! runs a target's tests as threads of one.

mod common;

use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::net::UnixStream;
use std::sync::Arc;

use atomos_syscall::net::{SendFlags, sendmsg};
use atomos_syscall_process::limit::{Resource, Rlimit, getrlimit, setrlimit};
use atomos_wayland::quota;
use atomos_wayland_protocols::wayland::server::wl_shm_pool::WlShmPool;
use atomos_wayland_server::DisconnectReason;
use wayland_client::Proxy as _;

use common::served::Kept;
use common::table::{open_in_the_table, raw_sync};
use common::{World, memory};

/// `wl_display.error.implementation`.
const IMPLEMENTATION: u32 = 3;

/// Room above what is open for the stray descriptors: fewer than two
/// messages' worth, and far fewer than the bound.
const ROOM: u64 = 40;

/// The descriptors one message carries beside it here: what a peer reads
/// at once.
const BESIDE: usize = 28;

/// Verifies: R22.32, R22.33. Technique: fault-injection -- a raw client
/// sends `wl_display.sync`s each with 28 descriptors beside it, at a
/// descriptor limit below the bound. Oracle: specification -- the receive
/// the kernel truncated ends the client with `implementation`, said, and
/// the other client's pool and surface are made.
#[test]
fn a_receive_the_kernel_truncated_ends_its_client_and_another_s_pool_is_made() {
    let mut world = World::new();
    let innocent_file = memory(4096);
    let (hostile, theirs) = UnixStream::pair().expect("a socket pair");
    let kept = Arc::new(Kept::default());
    let _hostile = world
        .display
        .handle()
        .insert_client(theirs, kept.clone())
        .expect("the raw client taken");
    world.pump();
    let spare = memory(16);
    let limit = open_in_the_table() + ROOM;
    let was = getrlimit(Resource::Nofile).expect("the limit");
    setrlimit(
        Resource::Nofile,
        Rlimit {
            current: Some(limit),
            maximum: was.maximum,
        },
    )
    .expect("the descriptor limit lowered");
    let mut sent = 0;
    let mut callback = 2_u32;
    while sent < quota::DESCRIPTORS {
        let beside: Vec<BorrowedFd<'_>> = std::iter::repeat_n(spare.as_fd(), BESIDE).collect();
        if sendmsg(&hostile, &raw_sync(callback), &beside, SendFlags::NOSIGNAL).is_err() {
            break;
        }
        sent += BESIDE;
        callback += 1;
        world.pump();
    }
    let reason = kept.reason.lock().expect("the reason's lock").clone();
    assert!(
        matches!(&reason, Some(DisconnectReason::ProtocolError(error))
            if error.code == IMPLEMENTATION && error.message.contains("MSG_CTRUNC")),
        "{reason:?}"
    );
    assert!(
        sent < quota::DESCRIPTORS,
        "ended before its bound, after {sent}"
    );
    let surfaces_before = world.server.surfaces.len();
    let pool = world
        .shm
        .create_pool(innocent_file.as_fd(), 4096, &world.queue(), ());
    world.pump();
    let _surface = world.compositor.create_surface(&world.queue(), ());
    world.pump();
    let made = world.server.surfaces.len() - surfaces_before;
    let pool_held = world
        .client
        .object_from_protocol_id::<WlShmPool>(&world.handle(), pool.id().protocol_id())
        .is_ok();
    assert_eq!(made, 1, "surfaces made 1");
    assert!(pool_held, "pool held by the server true");
    world.assert_served();
}

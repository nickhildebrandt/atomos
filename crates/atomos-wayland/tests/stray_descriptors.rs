// SPDX-License-Identifier: Apache-2.0

//! A client that sends descriptors beside requests that take none cannot
//! fill the compositor's table of descriptors: they wait counted against
//! its bound, `quota::DESCRIPTORS`, and past it the client is ended and
//! they are closed, so another client's pool arrives with its file and its
//! surface is made (rules R22.33; the porting record's D-1, closed by
//! roadmap M22.5). The process's limit is lowered to the bound and a little
//! more, so that descriptors no bound counted would fill the table: a
//! target of its own, as the limit is the process's and cargo runs a
//! target's tests as threads of one.
//!
//! The regression test of archreview r29's probe
//! (`probe_exhaustion_by_one_client_reaches_another`, r38 W2 and r61 Q2):
//! before M22.5, at a limit of 256, the hostile client's stray descriptors
//! took the table, the innocent client's `create_pool` arrived without its
//! file and nothing of it was made -- "surfaces made 0 -> 0; pool held by
//! the server false" (r38 W2, `run3.log`).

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

/// `wl_display.error.no_memory`.
const NO_MEMORY: u32 = 2;

/// Room above the bound for what the test's own clients and the server
/// open while the stray descriptors are read: the innocent client's pool
/// and the descriptors one read takes in before its message is judged.
const ROOM: u64 = 96;

/// The descriptors one message carries beside it here: what a peer reads
/// at once.
const BESIDE: usize = 28;

/// Verifies: R22.33. Technique: boundary, fault-injection -- a raw client
/// sends `wl_display.sync`s each with 28 descriptors beside it, at a
/// descriptor limit of the bound and a little more. Oracle: specification
/// -- the client is ended with `no_memory` at its bound, the table never
/// fills, and the other client's pool and surface are made.
#[test]
fn stray_descriptors_past_the_bound_end_their_client_and_another_s_pool_is_made() {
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
    let mut highest = 0;
    let mut sent = 0;
    let mut callback = 2_u32;
    // Twice the bound: stray descriptors no bound counted would take the
    // whole table.
    while sent < 2 * quota::DESCRIPTORS {
        let beside: Vec<BorrowedFd<'_>> = std::iter::repeat_n(spare.as_fd(), BESIDE).collect();
        if sendmsg(&hostile, &raw_sync(callback), &beside, SendFlags::NOSIGNAL).is_err() {
            break;
        }
        sent += BESIDE;
        callback += 1;
        world.pump();
        highest = highest.max(open_in_the_table());
    }
    let reason = kept.reason.lock().expect("the reason's lock").clone();
    assert!(
        matches!(&reason, Some(DisconnectReason::ProtocolError(error)) if error.code == NO_MEMORY),
        "{reason:?}"
    );
    assert!(
        sent <= quota::DESCRIPTORS + BESIDE,
        "ended within a message of its bound, after {sent}"
    );
    assert!(highest < limit, "{highest} of {limit} open at the most");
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
    println!("surfaces made {made}; pool held by the server {pool_held}");
    assert_eq!(made, 1, "surfaces made 1");
    assert!(pool_held, "pool held by the server true");
    world.assert_served();
}

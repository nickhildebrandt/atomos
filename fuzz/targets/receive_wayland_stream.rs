// SPDX-License-Identifier: Apache-2.0

//! The compositor's clients, read raw (§7: every outermost reader is fuzzed
//! raw, C-FUZZ-2; roadmap M0.570): any bytes, in any chunks, each with up
//! to 28 descriptors beside it, read by `atomos_wayland::clients::Clients::
//! dispatch` -- the reader the compositor's loop hands every client ready,
//! which counts each client's objects, the processor time its dispatches
//! take and the descriptors passed it against the compositor's quotas
//! (`atomos_wayland::quota`) around the wire's reading by the display of
//! `atomos_wayland_server` -- serving the reference compositor of
//! `atomos_wayland::harness`. The input's first byte says who the client
//! is: its remainder by 11 is a client of the public socket (0) or the
//! shell's component in the role of that place in `ShellRole::ALL`, so
//! that the globals a role alone is shown are reached too. The harness
//! serves neither the memory of the graphics card (`linux_dmabuf`), nor
//! the text input, nor the desktop shell's own protocol and the keys':
//! those are reached only framed, by `drive_compositor`'s globals and the
//! `drive_*` targets of their own. `read_wire_message` feeds the display
//! alone, a global of every argument's kind; the `drive_*` targets write
//! each request well framed. Here what no driver writes reaches the
//! compositor's handlers and the quotas behind them. What is checked, and
//! nothing more:
//!
//! - nothing panics, and no handler fails: a panic a handler's boundary
//!   catches, which ends only its client, is a defect all the same
//!   (`Dropped::Failed`);
//! - what the client reads is what the compositor did to it, heard off the
//!   client's end of the socket after every chunk, once the compositor
//!   sent what it had (`atomos_testkit::wire::Hearing`): each event framed
//!   whole within the longest message; a client ended with a protocol
//!   error read exactly one `wl_display.error`, on the object and of the
//!   code its access was told, in its words, as many whole characters of
//!   them as 127 bytes hold, and after it nothing but its connection's
//!   end; a client not ended so read none;
//! - once the client hangs up and the clients are dispatched again, it is
//!   forgotten, and forgotten once (`Clients::take_ended`), and the process
//!   holds exactly the descriptors it held before the input: every
//!   descriptor the client sent, and every one the compositor passed it,
//!   was closed.
//!
//! The client is any program the person runs, and every app; a shell's
//! component, where one is the client, is the compositor's own.
//!
//! Its seeds are written against the globals the reference compositor
//! announced, recorded on a build VM (2027-01-01, block wirefaults), each
//! for a client of the public socket: what a client of libwayland sends
//! first -- the registry asked for and a sync -- (`registry-and-sync`),
//! then every global it announced bound at the version it announced
//! (`every-global-bound`), a surface made and a pool of the memory file
//! beside it (`surface-and-pool`), descriptors beside requests that take
//! none past the bound (`stray-descriptors`), a `wl_registry.bind` of a
//! null interface (`bind-of-a-null-interface`, R92-4), and a request on no
//! object (`no-object`); and for the lock screen (`lock-every-global-bound`)
//! every global its role is shown bound, the lock's among them.
//!
//! Checksums: none.

use std::fs::File;
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::time::Duration;

use atomos_event_loop::EventLoop;
use atomos_syscall::fs::MemfdFlags;
use atomos_syscall::net::{SendFlags, sendmsg};
use atomos_testkit::wire::Hearing;
use atomos_wayland::access::ClientAccess;
use atomos_wayland::clients::{Clients, Dropped};
use atomos_wayland::harness::Harness;
use atomos_wayland_protocols::role::ShellRole;
use atomos_wayland_server::Display;

/// The most descriptors one chunk carries: what a peer reads at once.
const BESIDE: usize = 28;

/// How many times the clients are dispatched at most while one is ready:
/// one chunk's bytes and descriptors, one read a dispatch, and more.
const MOST_DISPATCHES: usize = 1024;

/// Who the client is, of the input's first byte: a client of the public
/// socket, or the shell's component in a role.
fn access_of(first: u8) -> ClientAccess {
    let place = usize::from(first) % (ShellRole::ALL.len() + 1);
    match place
        .checked_sub(1)
        .and_then(|role| ShellRole::ALL.get(role))
    {
        Some(role) => ClientAccess::shell(*role),
        None => ClientAccess::public(),
    }
}

/// The bytes of the memory file every chunk's descriptors are duplicates
/// of: a page, a pool's smallest.
const MEMORY_BYTES: u64 = 4096;

/// What the client heard held to how the compositor ended it, as its
/// access was told: exactly the protocol error it was ended with, and none
/// where it was ended without one or is served still.
fn judged(hearing: &Hearing, access: &ClientAccess) {
    let told = access.protocol_error();
    hearing.hold_to(
        told.as_ref()
            .map(|error| (error.object_id, error.code, error.message.as_str())),
    );
}

/// The descriptors the process holds.
fn open() -> usize {
    std::fs::read_dir("/proc/self/fd").map_or(0, Iterator::count)
}

/// The loop turned without a wait: whether it named a client ready --
/// something to read, hung up, or ended -- as the compositor's loop names
/// its clients, their sockets its sources.
fn ready(event_loop: &mut EventLoop<()>, clients: &Clients) -> bool {
    if let Err(error) = event_loop.dispatch(Some(Duration::ZERO), &mut ()) {
        panic!("the loop could not turn: {error}");
    }
    clients.ready()
}

/// The compositor's loop turned while a client is ready: the clients it
/// names dispatched by their reader, each handler's failure a defect, what
/// was answered sent.
fn turned(
    display: &mut Display<Harness>,
    harness: &mut Harness,
    clients: &mut Clients,
    event_loop: &mut EventLoop<()>,
) {
    for _ in 0..MOST_DISPATCHES {
        let _ready = ready(event_loop, clients);
        if let Err(error) = clients.dispatch(display, harness) {
            panic!("the clients could not be dispatched: {error}");
        }
        for dropped in clients.take_dropped() {
            if let Dropped::Failed { cause, .. } = dropped {
                panic!("a handler failed: {cause}");
            }
        }
        let _flushed = display.flush_clients();
        if !ready(event_loop, clients) {
            return;
        }
    }
    panic!("a client stayed ready past {MOST_DISPATCHES} dispatches");
}

/// One run: `data` a byte saying who the client is ([`access_of`]), then
/// chunks, each a length byte, a byte whose remainder by 29 is how many
/// descriptors go beside it, and its bytes.
fn exercise(data: &[u8], spare: &File) {
    let Some((first, chunks)) = data.split_first() else {
        return;
    };
    let before = open();
    {
        let mut display = Display::<Harness>::new(atomos_wayland::harness::wire::IDS);
        let Ok(mut harness) = Harness::new(&display.handle()) else {
            return;
        };
        let mut clients = Clients::new();
        let Ok(mut event_loop) = EventLoop::<()>::new() else {
            return;
        };
        if clients.serve_on(&event_loop.handle()).is_err() {
            return;
        }
        let Ok((theirs, ours)) = UnixStream::pair() else {
            return;
        };
        let access = Arc::new(access_of(*first));
        if clients
            .insert(&mut display.handle(), theirs, Arc::clone(&access))
            .is_err()
        {
            return;
        }
        let _waiting = ours.set_nonblocking(true);
        let mut hearing = Hearing::default();
        let mut rest = chunks;
        while let [length, beside, after @ ..] = rest {
            let length = usize::from(*length).min(after.len());
            let (chunk, next) = after.split_at(length);
            rest = next;
            let count = usize::from(*beside) % (BESIDE + 1);
            let descriptors: Vec<BorrowedFd<'_>> =
                std::iter::repeat_n(spare.as_fd(), count).collect();
            // A chunk the socket does not take, or of a client ended, is
            // not sent: what follows it goes on.
            if !chunk.is_empty() {
                let _sent = sendmsg(
                    &ours,
                    chunk,
                    &descriptors,
                    SendFlags::DONTWAIT | SendFlags::NOSIGNAL,
                );
            }
            turned(&mut display, &mut harness, &mut clients, &mut event_loop);
            let _heard = hearing.hear(&ours);
            judged(&hearing, &access);
        }
        // The client hangs up, its end open for reading what is left: one
        // whose socket is gone already is hung up all the same. Its
        // connection ends once the compositor let go of it: at the turn that
        // read the hang-up, or -- where it held descriptors passed it unread
        // as it was ended -- at the turn after it read them.
        let _shut = ours.shutdown(std::net::Shutdown::Write);
        for _ in 0..2 {
            turned(&mut display, &mut harness, &mut clients, &mut event_loop);
            let _heard = hearing.hear(&ours);
        }
        judged(&hearing, &access);
        assert!(access.is_disconnected(), "the client outlived its hang-up");
        assert!(
            hearing.is_ended(),
            "the client's end outlived its connection"
        );
        assert_eq!(hearing.partial(), [0_u8; 0], "bytes that frame no event");
        assert!(clients.is_empty(), "the client is served still");
        assert_eq!(clients.take_ended().len(), 1, "its end said once");
        drop(ours);
    }
    assert_eq!(open(), before, "a descriptor stayed open");
}

/// The memory file every chunk's descriptors are duplicates of, or the end
/// of the run.
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn spare() -> File {
    let made = atomos_syscall::fs::memfd_create("receive_wayland_stream", MemfdFlags::empty());
    let file = File::from(made.unwrap_or_else(|errno| {
        eprintln!("receive_wayland_stream: no memory file could be made: {errno:?}");
        std::process::exit(3);
    }));
    if let Err(error) = file.set_len(MEMORY_BYTES) {
        eprintln!("receive_wayland_stream: the memory file could not be sized: {error}");
        std::process::exit(3);
    }
    file
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run_with(spare, |spare, data| exercise(data, spare));
}

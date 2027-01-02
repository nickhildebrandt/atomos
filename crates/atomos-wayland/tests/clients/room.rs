// SPDX-License-Identifier: Apache-2.0

//! Room on a client's connection, watched by its source of the loop: a
//! connection awaited wakes the loop while it has room and never once
//! full or let be; one whose peer shut its reading is ended at the flush
//! that fails; one whose socket is full holds the rest in the backend.

use std::io::{Read as _, Write as _};
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::time::Instant;

use atomos_peer::Caller;
use atomos_syscall::net::sockopt::socket_send_buffer_size;
use atomos_testkit::timeout::Timeout;
use atomos_testkit::wire;
use atomos_wayland::access::ClientAccess;

use super::{Hostile, NEXT, Served, turns_for};

#[test]
fn a_connection_awaited_wakes_the_loop_while_it_has_room_and_never_once_full_or_let_be() {
    // State transitions of one connection's room: awaited with room -- a
    // quarter of its socket's send buffer -- its source wakes the loop;
    // filled by answers it does not read past that quarter (no room, the
    // loop quiet); read empty by its peer (room again, the loop woken); and
    // no longer awaited (quiet though it has room); a client not served has
    // none. Oracle: Linux's
    // `unix_writable`, the socket's send buffer as the kernel keeps it, and
    // the backend's flush.
    let mut served = Served::new(Hostile::default());
    let (mut client, id) = served.connect_known();
    let (other_end, other) = served.connect_known();
    let handle = served.display.handle();
    // A socket pair's ends are made with the same send buffer.
    let quarter = socket_send_buffer_size(&client).expect("its send buffer") / 4;
    assert_eq!(served.clients.room(&handle, &id), quarter);
    assert!(!served.woken());
    served.clients.await_room(std::slice::from_ref(&id));
    assert!(served.woken());
    // Callbacks answered, 24 bytes each with their `delete_id`: half again
    // a quarter of the send buffer, unread.
    let count = u32::try_from(quarter * 3 / 2 / 24).expect("a count");
    let syncs: Vec<u8> = (0..count)
        .flat_map(|index| wire::sync(NEXT + index))
        .collect();
    client.write_all(&syncs).expect("written");
    assert_eq!(served.drained(turns_for(syncs.len())), []);
    assert_eq!(served.clients.room(&handle, &id), 0);
    assert!(!served.woken());
    let events = wire::read_events(&mut client).expect("its events");
    assert_eq!(
        events.len(),
        2 * usize::try_from(count).expect("a count"),
        "every answer read, none lost"
    );
    assert_eq!(served.clients.room(&handle, &id), quarter);
    assert!(served.woken());
    served.clients.await_room(&[]);
    assert!(!served.woken());
    // A client not served has no room; one gone is not awaited.
    drop(other_end);
    let since = Instant::now();
    while served.clients.len() > 1 {
        assert!(
            since.elapsed() < Timeout::Answer.duration(),
            "the client gone was never forgotten"
        );
        served.turn().expect("a turn");
    }
    assert_eq!(served.clients.room(&handle, &other), 0);
    served.clients.await_room(&[other]);
    assert!(!served.woken());
}

#[test]
fn a_connection_whose_peer_shut_its_reading_is_ended_at_the_flush_that_fails_and_wakes_the_loop_no_more()
 {
    // State transition of a connection that takes nothing any more: its
    // peer shut its reading, so that its socket still polls writable, and
    // the backend holds an answer it cannot write. Asked for room, the
    // client is ended -- it has none -- and the next dispatch forgets it,
    // its source out of the loop, which is quiet then. Oracle: Linux's
    // `shutdown(2)` (`EPIPE` to the writer, `EPOLLOUT` still), and the
    // backend's end of the client.
    let mut served = Served::new(Hostile::default());
    let (mut client, id) = served.connect_known();
    let handle = served.display.handle();
    served.clients.await_room(std::slice::from_ref(&id));
    client
        .shutdown(std::net::Shutdown::Read)
        .expect("its reading shut");
    client.write_all(&wire::sync(NEXT)).expect("written");
    served.turn().expect("a turn");
    // The answer waits in the backend: the turn's flush failed.
    assert!(served.woken());
    assert_eq!(served.clients.room(&handle, &id), 0);
    let since = Instant::now();
    while !served.clients.is_empty() {
        assert!(
            since.elapsed() < Timeout::Answer.duration(),
            "the client ended was never forgotten"
        );
        served.turn().expect("a turn");
    }
    assert!(!served.woken());
    assert_eq!(served.clients.room(&handle, &id), 0);
}

#[test]
fn a_connection_whose_socket_is_full_holds_the_rest_in_the_backend_and_has_no_room_until_read() {
    // Boundary of the backend's own buffer: a socket of the least send
    // buffer the kernel keeps (SOCK_MIN_SNDBUF, some 4.5 KB), sent some
    // 7 KB of answers -- more than the socket takes, less than it and the
    // backend's 4 KB together. The rest waits in the backend, which a
    // flush cannot write: no room, the client not ended; read empty, the
    // rest is written, and once that is read too, room. Oracle: the
    // backend's flush and Linux's `unix_writable`.
    let mut served = Served::new(Hostile::default());
    let (ours, mut client) = UnixStream::pair().expect("a socket pair");
    atomos_syscall::net::sockopt::set_socket_send_buffer_size(&ours, 1)
        .expect("the least send buffer");
    let caller = Caller::of(&ours).ok();
    let id = served
        .clients
        .insert(
            &mut served.display.handle(),
            ours,
            Arc::new(ClientAccess::public().with_caller(caller)),
        )
        .expect("served")
        .id();
    let handle = served.display.handle();
    let syncs: Vec<u8> = (0..300)
        .flat_map(|index| wire::sync(NEXT + index))
        .collect();
    client.write_all(&syncs).expect("written");
    assert_eq!(served.drained(turns_for(syncs.len())), []);
    assert_eq!(served.clients.room(&handle, &id), 0);
    // Read as bytes, and parsed once: a read may end inside a message.
    let mut bytes = Vec::new();
    client.set_nonblocking(true).expect("non-blocking");
    let mut read = |bytes: &mut Vec<u8>| {
        let mut chunk = [0; 4096];
        while let Ok(count @ 1..) = client.read(&mut chunk) {
            bytes.extend_from_slice(&chunk[..count]);
        }
    };
    let since = Instant::now();
    loop {
        read(&mut bytes);
        if served.clients.room(&handle, &id) > 0 {
            break;
        }
        assert!(
            since.elapsed() < Timeout::Answer.duration(),
            "the connection never had room again"
        );
    }
    read(&mut bytes);
    let events = wire::events(&bytes);
    assert_eq!(events.len(), 600, "every answer read, none lost");
    assert!(wire::error(&events).is_none());
}

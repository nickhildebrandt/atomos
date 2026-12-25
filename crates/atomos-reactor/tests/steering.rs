// SPDX-License-Identifier: Apache-2.0

//! QUIC's datagrams steered by the kernel: a group of a reactor's
//! datagram sockets runs the steering program, and each crafted datagram
//! reaches the socket of the thread its connection ID names -- the
//! kernel's verdicts held to what `Steering::thread_of` says.

use std::net::{Ipv4Addr, SocketAddr, UdpSocket};

use atomos_reactor::sockets::datagram_sockets;
use atomos_reactor::steering::Steering;
use atomos_syscall::net::filter::attach_to_reuseport_group;

/// The datagram sockets of a group of `threads`, as `UdpSocket`s, steered
/// by `steering`, and their address.
fn steered(steering: Steering, threads: usize) -> (Vec<UdpSocket>, SocketAddr) {
    let (sockets, address) =
        datagram_sockets(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), threads, false)
            .expect("bound");
    let filter = steering.filter().expect("the program");
    attach_to_reuseport_group(&sockets[0], &filter).expect("attached");
    (sockets.into_iter().map(UdpSocket::from).collect(), address)
}

/// The places of the sockets that have something to read, each read.
fn taken_by(sockets: &[UdpSocket]) -> Vec<usize> {
    let mut room = [0; 2_048];
    sockets
        .iter()
        .enumerate()
        .filter(|(_, socket)| socket.recv(&mut room).is_ok())
        .map(|(place, _)| place)
        .collect()
}

/// A short header's datagram with `id` as its destination ID.
fn short(id: &[u8]) -> Vec<u8> {
    [&[0x41][..], id, &[0x5a; 40]].concat()
}

/// A long header's datagram -- an Initial of version 1 -- with `id` as its
/// destination ID.
fn long(id: &[u8]) -> Vec<u8> {
    let length = u8::try_from(id.len()).expect("an ID's length");
    [&[0xc3, 0, 0, 0, 1, length][..], id, &[0x5a; 40]].concat()
}

#[test]
fn each_stamped_datagram_reaches_the_thread_its_connection_id_names() {
    let threads = 4;
    let steering = Steering::new(threads, 3).expect("a steering");
    let (sockets, address) = steered(steering, threads);
    for socket in &sockets {
        socket.set_nonblocking(true).expect("not waiting");
    }
    let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("a sender");
    for thread in 0..threads {
        for noise in [0, 77, 200, 255] {
            let mut id = [0x11_u8; 8];
            steering.stamp(&mut id, thread, noise).expect("stamped");
            for datagram in [short(&id), long(&id)] {
                assert_eq!(steering.thread_of(&datagram), Some(thread));
                sender.send_to(&datagram, address).expect("sent");
                assert_eq!(taken_by(&sockets), [thread], "{datagram:02x?}");
            }
        }
    }
}

#[test]
fn a_client_s_id_too_short_for_the_stamp_is_left_to_the_kernel_s_hash() {
    let threads = 4;
    let steering = Steering::new(threads, 3).expect("a steering");
    let (sockets, address) = steered(steering, threads);
    for socket in &sockets {
        socket.set_nonblocking(true).expect("not waiting");
    }
    let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("a sender");
    let datagram = long(&[1, 2]);
    assert_eq!(steering.thread_of(&datagram), None);
    // The hash of one sender's addresses names one socket, each time.
    sender.send_to(&datagram, address).expect("sent");
    let first = taken_by(&sockets);
    assert_eq!(first.len(), 1);
    sender.send_to(&datagram, address).expect("sent");
    assert_eq!(taken_by(&sockets), first);
    // A client's own ID long enough: steered by its byte, at random.
    let initial = long(&[9, 9, 9, 6, 9, 9, 9, 9]);
    assert_eq!(steering.thread_of(&initial), Some(2));
    sender.send_to(&initial, address).expect("sent");
    assert_eq!(taken_by(&sockets), [2]);
}

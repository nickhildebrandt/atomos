// SPDX-License-Identifier: Apache-2.0

//! The frames of the handed sockets read many to a call (`recvmmsg(2)`),
//! each socket's in turn, and what the kernel says it handed and lost.
//!
//! **Why `recvmmsg`, not the mapped ring.** A `TPACKET_V3` ring hands frames
//! without a copy, about ten times cheaper per frame in system time (the
//! study ownids, section 5.4: 0.1-0.15 us against 1-2 us), but reading its
//! block headers out of memory shared with the kernel is `unsafe` beyond
//! one call through the C library: an eighth exception of CONTRIBUTING
//! section 3, the owner's alone. `recvmmsg` copies each frame once into
//! this reader's room and costs one call for up to [`FRAMES_A_CALL`]
//! frames; what a frame costs the packet path is the absolute budget of
//! `tests/budgets.rs`, whether the router's class carries it at line rate
//! the comparison lab's measurement, and the ring waits for its answer.
//!
//! A turn reads every socket until the kernel has nothing more or the
//! turn's bound is reached, so that a flood on one network delays the
//! others by one bound, never starves them.

use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use atomos_syscall::net::datagrams::{Room, recvmmsg};
use atomos_syscall::net::packet::{Tag, packet_statistics};
use atomos_syscall_process::Errno;

use crate::network::NetworkId;

/// The frames one call reads at the most: the prototype's 64 measured at
/// up to 1.07 Gbit/s without a loss (the study ownids, section 5.4).
pub const FRAMES_A_CALL: usize = 64;

/// The room of one frame: the longest packet a card's receive offload
/// (GRO, on by default for physical and virtio cards) hands a packet
/// socket -- IPv6's fixed header and the largest payload it can say,
/// longer than IPv4's largest packet --, under an Ethernet header and the
/// three tags the decoder reads. A segment of TCP's bulk direction is one such packet: read whole,
/// it is decoded and followed. Only a card whose `gro_max_size` was raised
/// past 65,536 (BIG TCP) hands longer ones, which are read cut, and
/// counted. `recvmmsg(2)` copies each frame's own length, so the room
/// costs its pages once ([`FRAMES_A_CALL`] of them, about 4 MiB) and no
/// copy a frame.
pub const FRAME_ROOM: usize = 40 + 65_535 + 14 + 3 * 4;

/// A socket handed for a network.
#[derive(Debug)]
pub struct Handed {
    /// The network it carries a copy of.
    pub network: NetworkId,
    /// The packet socket, bound to the network's card.
    pub socket: OwnedFd,
}

/// A frame read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Received<'a> {
    /// The network it came on.
    pub network: NetworkId,
    /// Its bytes, as far as the room held them.
    pub bytes: &'a [u8],
    /// The tag the kernel took off it.
    pub tag: Option<Tag>,
    /// Whether it was longer than its room, and cut.
    pub cut: bool,
}

/// What one socket's reading has counted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Counters {
    /// The frames read.
    pub frames: u64,
    /// Their bytes, as read.
    pub bytes: u64,
    /// The frames read cut.
    pub cut: u64,
    /// The calls that read at least one frame.
    pub calls: u64,
    /// The frames the kernel says it handed the socket.
    pub handed: u64,
    /// The frames the kernel says it lost, the socket's queue full.
    pub lost: u64,
}

/// The reader of the handed sockets.
#[derive(Debug)]
pub struct Reader {
    sockets: Vec<Handed>,
    counters: Vec<Counters>,
    room: Room,
}

impl Reader {
    /// The reader of `sockets`, each read [`FRAMES_A_CALL`] frames of
    /// [`FRAME_ROOM`] bytes to a call.
    #[must_use]
    pub fn new(sockets: Vec<Handed>) -> Self {
        Self {
            counters: vec![Counters::default(); sockets.len()],
            sockets,
            room: Room::new(FRAMES_A_CALL, FRAME_ROOM),
        }
    }

    /// The sockets, to be waited on.
    pub fn sockets(&self) -> impl Iterator<Item = BorrowedFd<'_>> {
        self.sockets.iter().map(|handed| handed.socket.as_fd())
    }

    /// Each socket's network and counters, in the order handed.
    pub fn counters(&self) -> impl Iterator<Item = (NetworkId, Counters)> {
        self.sockets
            .iter()
            .zip(&self.counters)
            .map(|(handed, counters)| (handed.network, *counters))
    }

    /// One turn: each socket read until the kernel has nothing more or
    /// `most` frames of it were read, each frame handed to `visit`; how
    /// many frames were read in all.
    ///
    /// # Errors
    ///
    /// The first error the kernel answered a socket with but
    /// [`Errno::AGAIN`] (nothing more) and [`Errno::INTR`]: `ENETDOWN`
    /// where its card went down, which the kernel says once. The sockets
    /// before it were read. A socket interrupted -- which a read that does
    /// not wait is not -- is read again in the next turn.
    pub fn turn(
        &mut self,
        most: usize,
        mut visit: impl FnMut(Received<'_>),
    ) -> Result<usize, Errno> {
        let mut read = 0;
        for (handed, counters) in self.sockets.iter().zip(&mut self.counters) {
            let mut this = 0;
            while this < most {
                let came = match recvmmsg(&handed.socket, &mut self.room) {
                    Ok(0) | Err(Errno::AGAIN | Errno::INTR) => break,
                    Err(error) => return Err(error),
                    Ok(came) => came,
                };
                counters.calls += 1;
                for frame in self.room.received() {
                    counters.frames += 1;
                    counters.bytes += frame.bytes.len() as u64;
                    counters.cut += u64::from(frame.cut);
                    visit(Received {
                        network: handed.network,
                        bytes: frame.bytes,
                        tag: frame.tag,
                        cut: frame.cut,
                    });
                }
                this += came;
            }
            read += this;
        }
        Ok(read)
    }

    /// The kernel's statistics of every socket added to its counters: the
    /// kernel counts from nought again after each answer.
    ///
    /// # Errors
    ///
    /// What the kernel answered the first socket it could not ask.
    pub fn take_statistics(&mut self) -> Result<(), Errno> {
        for (handed, counters) in self.sockets.iter().zip(&mut self.counters) {
            let statistics = packet_statistics(&handed.socket)?;
            counters.handed += u64::from(statistics.packets);
            counters.lost += u64::from(statistics.drops);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{FRAME_ROOM, FRAMES_A_CALL};

    /// Verifies: REQ-IDS-19. Technique: boundary. Oracle: specification.
    /// The longest packet receive offload hands a packet socket is IPv6's:
    /// its forty-byte header and a payload of 65,535 bytes, under an
    /// Ethernet header and three tags; a frame of it is read whole.
    #[test]
    fn a_frame_has_room_for_the_longest_packet_receive_offload_joins() {
        assert_eq!(FRAME_ROOM, 65_601);
        assert!(FRAME_ROOM >= 14 + 12 + 40 + usize::from(u16::MAX));
        assert!(FRAME_ROOM >= 14 + 12 + usize::from(u16::MAX));
        assert_eq!(FRAMES_A_CALL, 64);
    }
}

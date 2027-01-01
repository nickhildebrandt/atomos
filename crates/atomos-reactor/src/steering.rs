// SPDX-License-Identifier: Apache-2.0

//! QUIC's datagrams steered to the thread that holds their connection
//! (RFC 9000 section 5.1): each thread's UDP socket is one of an
//! `SO_REUSEPORT` group, and a classic BPF program the group runs on every
//! datagram reads the destination connection ID and answers the socket of
//! the thread named in it -- so that a connection's datagrams reach the
//! thread whose state they need, however the peer's address changes.
//!
//! A server stamps the connection IDs it issues ([`Steering::stamp`]): one
//! byte, at an offset of the ID chosen for the reactor, whose remainder by
//! the number of threads is the thread's index. The byte's other values
//! are chosen at random, so that the IDs of one thread's connections share
//! no byte an observer could link them by. A datagram whose ID was chosen
//! by the client -- an Initial packet's -- is steered by the same byte of
//! it, at random: the thread it reaches issues the connection's own ID,
//! stamped with its index, and every later datagram follows. A long
//! header's ID shorter than the stamp's offset is left to the kernel's hash
//! of the addresses.
//!
//! [`Steering::thread_of`] is what the program answers, in Rust: the
//! thread a datagram reaches. A datagram too short for one of the
//! program's loads -- no QUIC packet is -- ends it with nought, and
//! reaches the first thread.

use std::num::NonZeroU32;

use atomos_syscall::net::filter::{Filter, Instruction, Invalid, Size};

/// The offset of a long header's destination connection ID's length: past
/// the first byte and the four of the version.
const LONG_LENGTH: u16 = 5;

/// The most threads a group's byte steers: a byte's 256 values.
pub const MOST_THREADS: usize = 256;

/// The longest connection ID (RFC 9000 section 17.2): the stamp's offset
/// lies inside it.
pub const LONGEST_ID: usize = 20;

/// How a reactor's datagrams reach their thread: the number of threads and
/// the offset of the stamped byte in a connection ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Steering {
    threads: NonZeroU32,
    offset: u8,
}

atomos_error::error! {
    /// A steering refused: more threads than a byte names, or an offset past
    /// the longest connection ID.
    #[error("{threads} threads cannot be steered by the byte at offset {offset} of a connection ID")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Unsteerable {
        /// The threads asked for.
        pub threads: usize,
        /// The offset asked for.
        pub offset: usize,
    }
}

impl Steering {
    /// `threads` threads steered by the byte at `offset` of each
    /// connection ID.
    ///
    /// # Errors
    ///
    /// [`Unsteerable`] for no thread or more than [`MOST_THREADS`], or an
    /// offset at or past [`LONGEST_ID`].
    pub fn new(threads: usize, offset: usize) -> Result<Self, Unsteerable> {
        let refused = Unsteerable { threads, offset };
        let count = u32::try_from(threads)
            .ok()
            .filter(|_| threads <= MOST_THREADS)
            .and_then(NonZeroU32::new)
            .ok_or(refused)?;
        let offset = u8::try_from(offset)
            .ok()
            .filter(|&offset| usize::from(offset) < LONGEST_ID)
            .ok_or(refused)?;
        Ok(Self {
            threads: count,
            offset,
        })
    }

    /// The number of threads.
    #[must_use]
    pub fn threads(&self) -> usize {
        // At most `MOST_THREADS`.
        usize::try_from(self.threads.get()).unwrap_or(MOST_THREADS)
    }

    /// The offset of the stamped byte.
    #[must_use]
    pub fn offset(&self) -> usize {
        usize::from(self.offset)
    }

    /// The program the group runs: a short header's ID starts past its
    /// first byte, a long header's past its length.
    ///
    /// # Errors
    ///
    /// [`Invalid`] as [`Filter::new`] would refuse the program, which it
    /// never does: the program answers on every path, and its jumps land
    /// inside it, for every offset and count.
    pub fn filter(&self) -> Result<Filter, Invalid> {
        let offset = u16::from(self.offset);
        let program = [
            Instruction::load(Size::Byte, 0),
            // A long header: its own branch, four instructions on.
            Instruction::jump_if_any_set(0x80, 3, 0),
            Instruction::load(Size::Byte, 1 + offset),
            Instruction::modulo(self.threads),
            Instruction::answer_accumulator(),
            Instruction::load(Size::Byte, LONG_LENGTH),
            // An ID too short for the stamp: the kernel's hash.
            Instruction::jump_if_at_least(u32::from(offset) + 1, 0, 3),
            Instruction::load(Size::Byte, LONG_LENGTH + 1 + offset),
            Instruction::modulo(self.threads),
            Instruction::answer_accumulator(),
            Instruction::answer(u32::MAX),
        ];
        Filter::new(&program)
    }

    /// `id` stamped as `thread`'s: its byte at the offset set to a value
    /// whose remainder is `thread`, chosen by `noise` among those.
    ///
    /// # Errors
    ///
    /// [`Unsteerable`] for an ID too short for the offset or a thread past
    /// the last.
    pub fn stamp(&self, id: &mut [u8], thread: usize, noise: u8) -> Result<(), Unsteerable> {
        let threads = self.threads();
        let refused = Unsteerable {
            threads: thread,
            offset: self.offset(),
        };
        if thread >= threads {
            return Err(refused);
        }
        let byte = id.get_mut(self.offset()).ok_or(refused)?;
        // The values of the byte whose remainder is `thread`: `thread`,
        // `thread + threads`, and so on below 256.
        let choices = (MOST_THREADS - 1 - thread) / threads + 1;
        let value = thread + threads * (usize::from(noise) % choices);
        *byte = u8::try_from(value).map_err(|_| refused)?;
        Ok(())
    }

    /// The thread `datagram` reaches, as the program answers it: `None`
    /// where the kernel's hash chooses.
    #[must_use]
    pub fn thread_of(&self, datagram: &[u8]) -> Option<usize> {
        let byte = |at: usize| datagram.get(at).copied().unwrap_or(0);
        let threads = self.threads();
        let offset = self.offset();
        if byte(0) & 0x80 == 0 {
            return Some(usize::from(byte(1 + offset)) % threads);
        }
        // A load past the datagram's end ends the program with nought: a
        // runt reaches the first thread.
        let Some(&length) = datagram.get(usize::from(LONG_LENGTH)) else {
            return Some(0);
        };
        if usize::from(length) < offset + 1 {
            return None;
        }
        Some(usize::from(byte(usize::from(LONG_LENGTH) + 1 + offset)) % threads)
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{LONGEST_ID, MOST_THREADS, Steering, Unsteerable};

    /// A short header's datagram with `id` as its destination ID.
    fn short(id: &[u8]) -> Vec<u8> {
        let mut datagram = vec![0x40];
        datagram.extend_from_slice(id);
        datagram.extend_from_slice(&[0xaa; 24]);
        datagram
    }

    /// A long header's datagram with `id` as its destination ID.
    fn long(id: &[u8]) -> Vec<u8> {
        let mut datagram = vec![0xc0, 0, 0, 0, 1];
        datagram.push(u8::try_from(id.len()).expect("an ID's length"));
        datagram.extend_from_slice(id);
        datagram.extend_from_slice(&[0xbb; 24]);
        datagram
    }

    #[test]
    fn a_steering_names_at_most_a_byte_s_threads_inside_the_longest_id() {
        assert_eq!(
            Steering::new(0, 0),
            Err(Unsteerable {
                threads: 0,
                offset: 0
            })
        );
        assert!(Steering::new(MOST_THREADS + 1, 0).is_err());
        assert!(Steering::new(4, LONGEST_ID).is_err());
        let steering = Steering::new(MOST_THREADS, LONGEST_ID - 1).expect("the largest");
        assert_eq!((steering.threads(), steering.offset()), (256, 19));
        assert!(steering.filter().is_ok());
    }

    #[test]
    fn a_stamped_id_steers_short_and_long_headers_to_its_thread() {
        let steering = Steering::new(4, 2).expect("a steering");
        let mut id = [7_u8; 8];
        steering.stamp(&mut id, 3, 200).expect("stamped");
        assert_eq!(usize::from(id[2]) % 4, 3);
        assert_eq!(steering.thread_of(&short(&id)), Some(3));
        assert_eq!(steering.thread_of(&long(&id)), Some(3));
        // A long header's ID too short for the stamp: the kernel's hash.
        assert_eq!(steering.thread_of(&long(&id[..2])), None);
        // A runt: the first thread.
        assert_eq!(steering.thread_of(&[0xc0, 0, 0, 0, 1]), Some(0));
        // An ID too short to stamp, and a thread past the last.
        assert!(steering.stamp(&mut [0; 2], 1, 0).is_err());
        assert!(steering.stamp(&mut id, 4, 0).is_err());
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Whatever the noise, the stamp names its thread and no byte value
        /// is out of the byte's range.
        #[test]
        fn every_stamp_names_its_thread(
            threads in 1_usize..=MOST_THREADS,
            thread in 0_usize..MOST_THREADS,
            offset in 0_usize..LONGEST_ID,
            noise: u8,
        ) {
            let steering = Steering::new(threads, offset).expect("a steering");
            let thread = thread % threads;
            let mut id = [0_u8; LONGEST_ID];
            steering.stamp(&mut id, thread, noise).expect("stamped");
            prop_assert_eq!(steering.thread_of(&short(&id)), Some(thread));
            prop_assert_eq!(steering.thread_of(&long(&id)), Some(thread));
        }
    }
}

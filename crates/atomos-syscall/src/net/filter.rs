// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! rustix has no socket filter (roadmap M21.7).
//!
//! A socket's filter, socket(7)'s `SO_ATTACH_FILTER`: a classic BPF
//! program the kernel runs on every packet that arrives for the socket,
//! before it is queued, and which keeps it or drops it.
//!
//! A filter is made of the instructions [`Instruction`] makes -- loads of a
//! byte, a half-word or a word of the packet at a fixed offset or past the
//! index register, the packet's length, the load of the packet's type
//! ([`Instruction::load_packet_type`]), the index register set to a
//! constant or an IPv4 header's length, a mask, the index register taken
//! from the accumulator, a remainder by a constant that is never nought,
//! conditional jumps on constants, one unconditional jump (`BPF_JA`), and
//! the answers [`Instruction::accept`], [`Instruction::reject`],
//! [`Instruction::answer`] and [`Instruction::answer_accumulator`] -- and of
//! no other: no load of the kernel's ancillary data but the packet's type,
//! each named by its own constructor and never by an offset, no scratch
//! memory, no arithmetic that can divide by nought.
//!
//! The same program may instead choose the socket of an `SO_REUSEPORT`
//! group a datagram is handed to ([`attach_to_reuseport_group`],
//! `SO_ATTACH_REUSEPORT_CBPF`, socket(7)): there its answer is the
//! socket's place in the group, counted from nought in the order the
//! sockets were bound, and an answer past the last place leaves the choice
//! to the kernel's hash of the datagram's addresses and ports. Such a
//! program reads the datagram from its UDP payload on, and needs no
//! privilege. A [`Filter`] is a program of them
//! the kernel takes: [`Filter::new`] refuses, as the kernel's
//! `bpf_check_classic` would, one that is empty, longer than 4,096
//! instructions, jumps past its end or ends without an answer.
//!
//! A filter is attached only together with its lock ([`attach_and_lock`],
//! `SO_LOCK_FILTER`): from then on no call of any process holding the
//! socket replaces or removes it -- the property an engine handed a socket
//! relies on, since a socket's filter is what its owner chose, not what a
//! later holder of the descriptor wants.

use std::num::NonZeroU32;
use std::os::fd::AsFd;

use atomos_syscall_process::Errno;

use crate::raw;

/// `BPF_MAXINSNS`: the most instructions the kernel takes in one program.
pub const LONGEST: usize = 4096;

/// How much of the packet a load takes, in the network's order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Size {
    /// `BPF_B`: a byte.
    Byte,
    /// `BPF_H`: two bytes, a half-word.
    Half,
    /// `BPF_W`: four bytes, a word.
    Word,
}

impl Size {
    /// The size's bits of an instruction's code.
    const fn bits(self) -> u16 {
        match self {
            Self::Byte => 0x10,
            Self::Half => 0x08,
            Self::Word => 0x00,
        }
    }
}

/// `BPF_LD | BPF_ABS`: a load at a fixed offset.
const LOAD_ABSOLUTE: u16 = 0x20;
/// `SKF_AD_OFF + SKF_AD_PKTTYPE`, as the kernel reads the offset of a word's
/// load: the packet's type, where the kernel's ancillary data begins below
/// nought (`<linux/filter.h>`).
const PACKET_TYPE: u32 = (-0x1000_i32).cast_unsigned() + 4;
/// `BPF_LD | BPF_IND`: a load at an offset past the index register.
const LOAD_INDEXED: u16 = 0x40;
/// `BPF_LDX | BPF_B | BPF_MSH`: the index register set to four times the
/// low four bits of a byte -- an IPv4 header's length, from its first byte.
const LOAD_HEADER_LENGTH: u16 = 0xb1;
/// `BPF_LD | BPF_W | BPF_LEN`: the accumulator set to the packet's length.
const LOAD_LENGTH: u16 = 0x80;
/// `BPF_LDX | BPF_W | BPF_IMM`: the index register set to a constant.
const SET_INDEX: u16 = 0x01;
/// `BPF_ALU | BPF_SUB | BPF_X`: the index register taken from the
/// accumulator.
const SUBTRACT_INDEX: u16 = 0x1c;
/// `BPF_JMP | BPF_JA`: an unconditional jump, whatever the accumulator
/// holds.
const JUMP: u16 = 0x05;
/// `BPF_ALU | BPF_AND | BPF_K`: the accumulator masked by a constant.
const AND: u16 = 0x54;
/// `BPF_JMP | BPF_JEQ | BPF_K`.
const JUMP_IF_EQUAL: u16 = 0x15;
/// `BPF_JMP | BPF_JGT | BPF_K`.
const JUMP_IF_GREATER: u16 = 0x25;
/// `BPF_JMP | BPF_JGE | BPF_K`.
const JUMP_IF_AT_LEAST: u16 = 0x35;
/// `BPF_JMP | BPF_JSET | BPF_K`.
const JUMP_IF_ANY_SET: u16 = 0x45;
/// `BPF_ALU | BPF_MOD | BPF_K`: the accumulator's remainder by a constant.
const MODULO: u16 = 0x94;
/// `BPF_RET | BPF_K`: a constant answered, the bytes of the packet kept.
const RETURN: u16 = 0x06;
/// `BPF_RET | BPF_A`: the accumulator answered.
const RETURN_ACCUMULATOR: u16 = 0x16;

/// What [`Instruction::accept`] answers: every byte of the packet kept.
const WHOLE: u32 = u32::MAX;

/// Whom a packet was for, as the kernel classes it when it arrives
/// (packet(7), `sll_pkttype`): what [`Instruction::load_packet_type`] loads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PacketType {
    /// `PACKET_HOST`: addressed to this host.
    Host,
    /// `PACKET_BROADCAST`: to the link's broadcast address.
    Broadcast,
    /// `PACKET_MULTICAST`: to a group address.
    Multicast,
    /// `PACKET_OTHERHOST`: to another host -- a frame a card in promiscuous
    /// mode took, or one the kernel took a VLAN's tag off that no VLAN's
    /// interface of the card carries (measurement 0593).
    OtherHost,
    /// `PACKET_OUTGOING`: sent by this host, looped back to a socket.
    Outgoing,
}

impl PacketType {
    /// Its number, as the kernel's field holds it.
    #[must_use]
    pub const fn value(self) -> u32 {
        match self {
            Self::Host => 0,
            Self::Broadcast => 1,
            Self::Multicast => 2,
            Self::OtherHost => 3,
            Self::Outgoing => 4,
        }
    }
}

/// One instruction of a socket's filter, `struct sock_filter`: only the
/// kinds this module makes. An offset is at most 65,535, so that no load of
/// a packet's own bytes reaches the kernel's ancillary data (`SKF_AD_OFF`
/// and the offsets below nought), which such a load never means; the one
/// value of it a filter reads, the packet's type, is loaded by its own
/// constructor. A load past the packet's end ends the program with the
/// answer nought: the packet is dropped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Instruction {
    code: u16,
    jump_if_true: u8,
    jump_if_false: u8,
    constant: u32,
}

impl Instruction {
    /// The accumulator loaded with the `size` of the packet at `offset`.
    #[must_use]
    pub const fn load(size: Size, offset: u16) -> Self {
        Self::of(LOAD_ABSOLUTE | size.bits(), offset as u32, 0, 0)
    }

    /// The accumulator loaded with the packet's type, a [`PacketType`]'s
    /// [`value`](PacketType::value) -- the kernel's ancillary datum
    /// `SKF_AD_PKTTYPE`, read as the kernel classed the packet when it
    /// arrived. At a packet socket bound to one protocol, a frame the kernel
    /// took a VLAN's tag off that no VLAN's interface of its card carries
    /// is [`PacketType::OtherHost`] (measurement 0593).
    #[must_use]
    pub const fn load_packet_type() -> Self {
        Self::of(LOAD_ABSOLUTE | Size::Word.bits(), PACKET_TYPE, 0, 0)
    }

    /// The accumulator loaded with the `size` of the packet at `offset`
    /// past the index register -- past an IPv4 header, once
    /// [`load_header_length`](Self::load_header_length) set it.
    #[must_use]
    pub const fn load_indexed(size: Size, offset: u16) -> Self {
        Self::of(LOAD_INDEXED | size.bits(), offset as u32, 0, 0)
    }

    /// The index register loaded with the length of the IPv4 header whose
    /// first byte is at `offset`: four times its low four bits.
    #[must_use]
    pub const fn load_header_length(offset: u16) -> Self {
        Self::of(LOAD_HEADER_LENGTH, offset as u32, 0, 0)
    }

    /// The accumulator loaded with the packet's length, in bytes.
    #[must_use]
    pub const fn load_length() -> Self {
        Self::of(LOAD_LENGTH, 0, 0, 0)
    }

    /// The index register set to `value`: the offset a
    /// [`load_indexed`](Self::load_indexed) loads past.
    #[must_use]
    pub const fn set_index(value: u32) -> Self {
        Self::of(SET_INDEX, value, 0, 0)
    }

    /// The index register taken from the accumulator, as unsigned numbers
    /// of 32 bits wrap: what a length holds past an offset, or more than
    /// any packet's length where the offset lies past its end.
    #[must_use]
    pub const fn subtract_index() -> Self {
        Self::of(SUBTRACT_INDEX, 0, 0, 0)
    }

    /// The accumulator, its bits outside `mask` cleared.
    #[must_use]
    pub const fn and(mask: u32) -> Self {
        Self::of(AND, mask, 0, 0)
    }

    /// The accumulator's remainder by `divisor`, which is never nought.
    #[must_use]
    pub const fn modulo(divisor: NonZeroU32) -> Self {
        Self::of(MODULO, divisor.get(), 0, 0)
    }

    /// On past `if_true` instructions where the accumulator is `value`,
    /// past `if_false` where not.
    #[must_use]
    pub const fn jump_if_equal(value: u32, if_true: u8, if_false: u8) -> Self {
        Self::of(JUMP_IF_EQUAL, value, if_true, if_false)
    }

    /// On past `if_true` instructions where the accumulator is more than
    /// `value`, past `if_false` where not.
    #[must_use]
    pub const fn jump_if_greater(value: u32, if_true: u8, if_false: u8) -> Self {
        Self::of(JUMP_IF_GREATER, value, if_true, if_false)
    }

    /// On past `if_true` instructions where the accumulator is at least
    /// `value`, past `if_false` where not.
    #[must_use]
    pub const fn jump_if_at_least(value: u32, if_true: u8, if_false: u8) -> Self {
        Self::of(JUMP_IF_AT_LEAST, value, if_true, if_false)
    }

    /// On past `if_true` instructions where the accumulator has any bit of
    /// `mask` set, past `if_false` where none.
    #[must_use]
    pub const fn jump_if_any_set(mask: u32, if_true: u8, if_false: u8) -> Self {
        Self::of(JUMP_IF_ANY_SET, mask, if_true, if_false)
    }

    /// On past `offset` instructions, whatever the accumulator holds: the
    /// one jump that reaches further than 255.
    #[must_use]
    pub const fn jump(offset: u32) -> Self {
        Self::of(JUMP, offset, 0, 0)
    }

    /// The packet kept, whole.
    #[must_use]
    pub const fn accept() -> Self {
        Self::of(RETURN, WHOLE, 0, 0)
    }

    /// The packet dropped.
    #[must_use]
    pub const fn reject() -> Self {
        Self::of(RETURN, 0, 0, 0)
    }

    /// `value` answered: of a socket's filter, the bytes of the packet
    /// kept, nought dropping it; of an `SO_REUSEPORT` group's, the place
    /// of the socket that takes it.
    #[must_use]
    pub const fn answer(value: u32) -> Self {
        Self::of(RETURN, value, 0, 0)
    }

    /// The accumulator answered, as [`answer`](Self::answer) answers a
    /// constant.
    #[must_use]
    pub const fn answer_accumulator() -> Self {
        Self::of(RETURN_ACCUMULATOR, 0, 0, 0)
    }

    /// An instruction of its four fields.
    const fn of(code: u16, constant: u32, jump_if_true: u8, jump_if_false: u8) -> Self {
        Self {
            code,
            jump_if_true,
            jump_if_false,
            constant,
        }
    }

    /// The farthest it leads on, where it is a jump, whose ways the
    /// program must hold: an unconditional jump (`BPF_JA`), its offset; a
    /// conditional jump, the longer of its two ways.
    fn reach(self) -> Option<usize> {
        if self.code == JUMP {
            Some(usize::try_from(self.constant).unwrap_or(usize::MAX))
        } else if self.code & 0x07 == 0x05 {
            Some(usize::from(self.jump_if_true.max(self.jump_if_false)))
        } else {
            None
        }
    }

    /// Whether it answers: the program ends there.
    const fn answers(self) -> bool {
        self.code == RETURN || self.code == RETURN_ACCUMULATOR
    }

    /// The instruction as the kernel reads it.
    const fn raw(self) -> libc::sock_filter {
        libc::sock_filter {
            code: self.code,
            jt: self.jump_if_true,
            jf: self.jump_if_false,
            k: self.constant,
        }
    }
}

atomos_error::error! {
    /// Why a program is no filter the kernel takes.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub enum Invalid {
        /// It has no instruction.
        #[error("a filter of no instruction: the kernel takes one that answers")]
        Empty,
        /// It has more than [`LONGEST`].
        #[error("a filter of {length} instructions: the kernel takes at most 4,096")]
        TooLong {
            /// How many it has.
            length: usize,
        },
        /// A jump of it leads past its last instruction.
        #[error("instruction {at} of the filter jumps past its last")]
        JumpsOutside {
            /// The jump's place, counted from nought.
            at: usize,
        },
        /// Its last instruction does not answer.
        #[error("the filter's last instruction does not answer: it must accept, reject or answer")]
        Unanswered,
    }
}

/// A program of [`Instruction`]s the kernel takes as a socket's filter.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Filter {
    program: Vec<Instruction>,
}

impl Filter {
    /// The filter of `program`.
    ///
    /// # Errors
    ///
    /// [`Invalid`] for a program the kernel would refuse with `EINVAL`.
    pub fn new(program: &[Instruction]) -> Result<Self, Invalid> {
        match program.last() {
            None => return Err(Invalid::Empty),
            Some(_) if program.len() > LONGEST => {
                return Err(Invalid::TooLong {
                    length: program.len(),
                });
            }
            Some(last) if !last.answers() => return Err(Invalid::Unanswered),
            Some(_) => {}
        }
        if let Some(at) = program.iter().enumerate().position(|(at, instruction)| {
            let left = program.len() - at - 1;
            instruction.reach().is_some_and(|reach| reach >= left)
        }) {
            return Err(Invalid::JumpsOutside { at });
        }
        Ok(Self {
            program: program.to_vec(),
        })
    }
}

/// `setsockopt(SO_ATTACH_FILTER)` and then `setsockopt(SO_LOCK_FILTER)`:
/// `filter` attached to the socket, and locked there -- no later call
/// attaches another or detaches it (`EPERM`), whoever holds the socket.
///
/// # Errors
///
/// What the kernel answered: [`Errno::PERM`] where the socket's filter is
/// locked already. A socket whose filter could not be locked is the
/// caller's to drop, as one that has none.
pub fn attach_and_lock(socket: impl AsFd, filter: &Filter) -> Result<(), Errno> {
    let socket = socket.as_fd();
    let program: Vec<libc::sock_filter> = filter
        .program
        .iter()
        .map(|instruction| instruction.raw())
        .collect();
    raw::net::attach_filter(socket, &program)?;
    raw::net::setsockopt(socket, libc::SOL_SOCKET, libc::SO_LOCK_FILTER, &1)
}

/// `setsockopt(SO_ATTACH_REUSEPORT_CBPF)`: `filter` chooses, for every
/// datagram or connection that arrives for the `SO_REUSEPORT` group the
/// socket is bound in, the socket of the group that takes it -- its answer
/// is that socket's place, in the order the group's sockets were bound;
/// an answer past the last place leaves the choice to the kernel's hash.
/// The program reads a datagram from its UDP payload on. It is the
/// group's, whichever of its sockets it is attached through, and a later
/// one replaces it.
///
/// # Errors
///
/// What the kernel answered: [`Errno::INVAL`] for a socket bound in no
/// group, nor set to join one where it is bound (`SO_REUSEPORT`).
pub fn attach_to_reuseport_group(socket: impl AsFd, filter: &Filter) -> Result<(), Errno> {
    let program: Vec<libc::sock_filter> = filter
        .program
        .iter()
        .map(|instruction| instruction.raw())
        .collect();
    raw::net::attach_reuseport_filter(socket.as_fd(), &program)
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddrV4};
    use std::num::NonZeroU32;
    use std::os::fd::{AsFd as _, OwnedFd};

    use atomos_syscall_process::Errno;
    use proptest::prelude::{Strategy, any, prop, prop_oneof, proptest};

    use super::{Filter, Instruction, Invalid, LONGEST, PacketType, Size};
    use crate::event::{PollFd, PollFlags};
    use crate::net::{AddressFamily, RecvFlags, SocketType};
    use crate::time::Timespec;

    /// A datagram socket of the loopback's, bound to a port of its own.
    fn bound() -> (OwnedFd, SocketAddrV4) {
        let socket =
            crate::net::socket(AddressFamily::INET, SocketType::DGRAM, None).expect("made");
        crate::net::bind(&socket, &SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).expect("bound");
        let at = SocketAddrV4::try_from(crate::net::getsockname(&socket).expect("its address"))
            .expect("IPv4");
        (socket, at)
    }

    /// Whether the kernel attaches `program` to a socket as it is, with no
    /// check of ours before.
    fn taken_by_the_kernel(program: &[Instruction]) -> Result<(), Errno> {
        let (socket, _) = bound();
        let raw: Vec<libc::sock_filter> = program
            .iter()
            .map(|instruction| instruction.raw())
            .collect();
        crate::raw::net::attach_filter(socket.as_fd(), &raw)
    }

    /// Any instruction this module makes, its jumps short.
    fn instruction() -> impl Strategy<Value = Instruction> {
        let size = prop_oneof![
            proptest::strategy::Just(Size::Byte),
            proptest::strategy::Just(Size::Half),
            proptest::strategy::Just(Size::Word),
        ];
        let jump = || (any::<u32>(), 0_u8..6, 0_u8..6);
        prop_oneof![
            (size.clone(), any::<u16>()).prop_map(|(size, at)| Instruction::load(size, at)),
            (size, any::<u16>()).prop_map(|(size, at)| Instruction::load_indexed(size, at)),
            any::<u16>().prop_map(Instruction::load_header_length),
            proptest::strategy::Just(Instruction::load_length()),
            any::<u32>().prop_map(Instruction::set_index),
            proptest::strategy::Just(Instruction::subtract_index()),
            any::<u32>().prop_map(Instruction::and),
            // On within the program's few, or past any program's end.
            prop_oneof![0_u32..12, any::<u32>()].prop_map(Instruction::jump),
            jump().prop_map(|(value, yes, no)| Instruction::jump_if_equal(value, yes, no)),
            jump().prop_map(|(value, yes, no)| Instruction::jump_if_greater(value, yes, no)),
            jump().prop_map(|(value, yes, no)| Instruction::jump_if_at_least(value, yes, no)),
            jump().prop_map(|(value, yes, no)| Instruction::jump_if_any_set(value, yes, no)),
            (1..=u32::MAX).prop_map(|divisor| {
                Instruction::modulo(NonZeroU32::new(divisor).expect("never nought"))
            }),
            proptest::strategy::Just(Instruction::accept()),
            proptest::strategy::Just(Instruction::reject()),
            any::<u32>().prop_map(Instruction::answer),
            proptest::strategy::Just(Instruction::answer_accumulator()),
            proptest::strategy::Just(Instruction::load_packet_type()),
        ]
    }

    /// Verifies: REQ-SYSCALL-2. Technique: boundary. Oracle: observation.
    #[test]
    fn a_program_is_a_filter_from_one_to_4096_instructions_ending_in_an_answer() {
        // The kernel's own bounds, each side: `BPF_MAXINSNS`, and nought.
        let longest = vec![Instruction::accept(); LONGEST];
        assert!(Filter::new(&longest).is_ok());
        assert_eq!(taken_by_the_kernel(&longest), Ok(()));
        let longer = vec![Instruction::reject(); LONGEST + 1];
        assert_eq!(
            Filter::new(&longer),
            Err(Invalid::TooLong {
                length: LONGEST + 1
            })
        );
        assert_eq!(taken_by_the_kernel(&longer), Err(Errno::INVAL));
        assert_eq!(Filter::new(&[]), Err(Invalid::Empty));
        assert_eq!(taken_by_the_kernel(&[]), Err(Errno::INVAL));
        // A jump to the last instruction is the farthest one; one further
        // leads out.
        let farthest = [
            Instruction::load(Size::Byte, 0),
            Instruction::jump_if_equal(1, 1, 0),
            Instruction::reject(),
            Instruction::accept(),
        ];
        assert!(Filter::new(&farthest).is_ok());
        assert_eq!(taken_by_the_kernel(&farthest), Ok(()));
        let out = [
            Instruction::load(Size::Byte, 0),
            Instruction::jump_if_equal(1, 0, 2),
            Instruction::reject(),
            Instruction::accept(),
        ];
        assert_eq!(Filter::new(&out), Err(Invalid::JumpsOutside { at: 1 }));
        assert_eq!(taken_by_the_kernel(&out), Err(Errno::INVAL));
        // An unconditional jump is held to the program as a conditional
        // one is, by its offset, however far.
        let on = [
            Instruction::jump(1),
            Instruction::reject(),
            Instruction::accept(),
        ];
        assert!(Filter::new(&on).is_ok());
        assert_eq!(taken_by_the_kernel(&on), Ok(()));
        for past in [2, u32::MAX] {
            let off = [
                Instruction::jump(past),
                Instruction::reject(),
                Instruction::accept(),
            ];
            assert_eq!(Filter::new(&off), Err(Invalid::JumpsOutside { at: 0 }));
            assert_eq!(taken_by_the_kernel(&off), Err(Errno::INVAL));
        }
        let unanswered = [Instruction::accept(), Instruction::and(1)];
        assert_eq!(Filter::new(&unanswered), Err(Invalid::Unanswered));
        assert_eq!(taken_by_the_kernel(&unanswered), Err(Errno::INVAL));
        assert_eq!(
            Invalid::JumpsOutside { at: 1 }.to_string(),
            "instruction 1 of the filter jumps past its last"
        );
    }

    /// Verifies: REQ-SYSCALL-2. Technique: state-transition. Oracle: observation.
    #[test]
    fn a_locked_filter_is_neither_replaced_nor_removed_and_an_unlocked_one_is() {
        let filter = Filter::new(&[Instruction::accept()]).expect("a filter");
        let detached = |socket: &OwnedFd| {
            crate::raw::net::setsockopt(
                socket.as_fd(),
                libc::SOL_SOCKET,
                libc::SO_DETACH_FILTER,
                &0,
            )
        };
        // Unlocked: attached, replaced and removed, as any holder may.
        let (open, _) = bound();
        let raw = [Instruction::accept().raw()];
        assert_eq!(crate::raw::net::attach_filter(open.as_fd(), &raw), Ok(()));
        assert_eq!(crate::raw::net::attach_filter(open.as_fd(), &raw), Ok(()));
        assert_eq!(detached(&open), Ok(()));
        // Locked: neither, from the lock on.
        let (locked, _) = bound();
        assert_eq!(super::attach_and_lock(&locked, &filter), Ok(()));
        assert_eq!(super::attach_and_lock(&locked, &filter), Err(Errno::PERM));
        assert_eq!(
            crate::raw::net::attach_filter(locked.as_fd(), &raw),
            Err(Errno::PERM)
        );
        assert_eq!(detached(&locked), Err(Errno::PERM));
        // A descriptor of no socket has no filter to take.
        let pipe = std::io::pipe().expect("a pipe").0;
        assert_eq!(super::attach_and_lock(&pipe, &filter), Err(Errno::NOTSOCK));
    }

    /// Verifies: REQ-SYSCALL-2. Technique: partition. Oracle: specification.
    #[test]
    fn each_instruction_is_the_kernel_s_code() {
        use linux_raw_sys::ptrace as kernel;
        let code = |instruction: Instruction| u32::from(instruction.raw().code);
        for (size, theirs) in [
            (Size::Byte, kernel::BPF_B),
            (Size::Half, kernel::BPF_H),
            (Size::Word, kernel::BPF_W),
        ] {
            assert_eq!(
                code(Instruction::load(size, 0)),
                kernel::BPF_LD | theirs | kernel::BPF_ABS
            );
            assert_eq!(
                code(Instruction::load_indexed(size, 0)),
                kernel::BPF_LD | theirs | kernel::BPF_IND
            );
        }
        // The packet's type: a word's load at the kernel's ancillary
        // offset of it, below nought.
        assert_eq!(
            code(Instruction::load_packet_type()),
            kernel::BPF_LD | kernel::BPF_W | kernel::BPF_ABS
        );
        assert_eq!(
            Instruction::load_packet_type().raw().k,
            kernel::SKF_AD_OFF.cast_unsigned() + kernel::SKF_AD_PKTTYPE
        );
        assert_eq!(
            code(Instruction::load_header_length(0)),
            kernel::BPF_LDX | kernel::BPF_B | kernel::BPF_MSH
        );
        assert_eq!(
            code(Instruction::load_length()),
            kernel::BPF_LD | kernel::BPF_W | kernel::BPF_LEN
        );
        assert_eq!(
            code(Instruction::set_index(0)),
            kernel::BPF_LDX | kernel::BPF_W | kernel::BPF_IMM
        );
        assert_eq!(Instruction::set_index(7).raw().k, 7);
        assert_eq!(
            code(Instruction::subtract_index()),
            kernel::BPF_ALU | kernel::BPF_SUB | kernel::BPF_X
        );
        assert_eq!(
            code(Instruction::and(0)),
            kernel::BPF_ALU | kernel::BPF_AND | kernel::BPF_K
        );
        assert_eq!(code(Instruction::jump(9)), kernel::BPF_JMP | kernel::BPF_JA);
        assert_eq!(Instruction::jump(9).raw().k, 9);
        for (jump, theirs) in [
            (Instruction::jump_if_equal(0, 0, 0), kernel::BPF_JEQ),
            (Instruction::jump_if_greater(0, 0, 0), kernel::BPF_JGT),
            (Instruction::jump_if_at_least(0, 0, 0), kernel::BPF_JGE),
            (Instruction::jump_if_any_set(0, 0, 0), kernel::BPF_JSET),
        ] {
            assert_eq!(code(jump), kernel::BPF_JMP | theirs | kernel::BPF_K);
        }
        assert_eq!(
            code(Instruction::modulo(NonZeroU32::MIN)),
            kernel::BPF_ALU | kernel::BPF_MOD | kernel::BPF_K
        );
        assert_eq!(code(Instruction::accept()), kernel::BPF_RET | kernel::BPF_K);
        assert_eq!(
            code(Instruction::answer(7)),
            kernel::BPF_RET | kernel::BPF_K
        );
        assert_eq!(Instruction::answer(7).raw().k, 7);
        assert_eq!(
            code(Instruction::answer_accumulator()),
            kernel::BPF_RET | kernel::BPF_A
        );
        assert_eq!(Instruction::accept().raw().k, u32::MAX);
        assert_eq!(Instruction::reject().raw().k, 0);
        assert_eq!(
            LONGEST,
            usize::try_from(kernel::BPF_MAXINSNS).expect("small")
        );
        assert_eq!(
            size_of::<libc::sock_filter>(),
            size_of::<kernel::sock_filter>()
        );
        assert_eq!(
            size_of::<libc::sock_fprog>(),
            size_of::<kernel::sock_fprog>()
        );
        for (ours, theirs) in [
            (libc::SO_ATTACH_FILTER, linux_raw_sys::net::SO_ATTACH_FILTER),
            (libc::SO_DETACH_FILTER, linux_raw_sys::net::SO_DETACH_FILTER),
            (libc::SO_LOCK_FILTER, linux_raw_sys::net::SO_LOCK_FILTER),
            (
                crate::raw::net::SO_ATTACH_REUSEPORT_CBPF,
                linux_raw_sys::net::SO_ATTACH_REUSEPORT_CBPF,
            ),
        ] {
            assert_eq!(ours.cast_unsigned(), theirs);
        }
    }

    /// `count` datagram sockets of the loopback's, each not waiting and
    /// set to share their port, bound in this order to one port: an
    /// `SO_REUSEPORT` group whose places are their indices; and its
    /// address.
    fn group(count: usize) -> (Vec<OwnedFd>, SocketAddrV4) {
        let mut sockets: Vec<OwnedFd> = Vec::new();
        let mut at = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0);
        for _ in 0..count {
            let socket = crate::net::socket_waiting(
                AddressFamily::INET,
                SocketType::DGRAM,
                None,
                crate::net::Waiting::Returns,
            )
            .expect("made");
            crate::net::sockopt::set_socket_reuseport(&socket, true).expect("shared");
            crate::net::bind(&socket, &at).expect("bound");
            at = SocketAddrV4::try_from(crate::net::getsockname(&socket).expect("its address"))
                .expect("IPv4");
            sockets.push(socket);
        }
        (sockets, at)
    }

    /// The place in `sockets` of the one that took the datagram sent last,
    /// waited for by poll(2), and its first byte.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test of atomos-syscall's own, over the poll(2) it owns (ci/owners.tsv, decision 0149)"
    )]
    fn taken_by(sockets: &[OwnedFd]) -> (usize, u8) {
        let mut ready: Vec<PollFd<'_>> = sockets
            .iter()
            .map(|socket| PollFd::new(socket, PollFlags::IN))
            .collect();
        let within = Timespec {
            tv_sec: 30,
            tv_nsec: 0,
        };
        assert_eq!(crate::event::poll(&mut ready, Some(&within)), Ok(1));
        let place = ready
            .iter()
            .position(|polled| polled.revents().contains(PollFlags::IN))
            .expect("one ready");
        let mut buffer = [0_u8; 8];
        let (put, _) =
            crate::net::recv(&sockets[place], &mut buffer, RecvFlags::DONTWAIT).expect("received");
        assert_eq!(put, 2);
        (place, buffer[0])
    }

    /// Verifies: REQ-SYSCALL-2. Technique: partition. Oracle: observation.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "its tests send datagrams through the socket filters they judge (ci/raw-datagram-senders.tsv)"
    )]
    fn a_group_s_filter_hands_each_datagram_to_the_socket_its_answer_places() {
        // The kernel is the oracle: four sockets bound in order, a program
        // answering the payload's first byte modulo four, and each
        // datagram taken by the socket of that place -- the byte the QUIC
        // steering reads from a connection's ID.
        let (sockets, at) = group(4);
        let four = NonZeroU32::new(4).expect("four");
        let steering = Filter::new(&[
            Instruction::load(Size::Byte, 0),
            Instruction::modulo(four),
            Instruction::answer_accumulator(),
        ])
        .expect("a filter");
        super::attach_to_reuseport_group(&sockets[2], &steering).expect("attached");
        let (sender, _) = bound();
        for byte in [0_u8, 1, 2, 3, 4, 5, 6, 7, 250, 255] {
            crate::net::sendto(&sender, &[byte, 0], &at).expect("sent");
            assert_eq!(taken_by(&sockets), (usize::from(byte % 4), byte));
        }
        // An answer past the last place is the kernel's hash's to place:
        // one socket of the group takes it, whichever.
        let elsewhere = Filter::new(&[Instruction::answer(99)]).expect("a filter");
        super::attach_to_reuseport_group(&sockets[0], &elsewhere).expect("replaced");
        crate::net::sendto(&sender, &[42, 0], &at).expect("sent");
        assert_eq!(taken_by(&sockets).1, 42);
        // A socket bound in no group has none to filter.
        let (alone, _) = bound();
        assert_eq!(
            super::attach_to_reuseport_group(&alone, &steering),
            Err(Errno::INVAL)
        );
    }

    /// Verifies: REQ-SYSCALL-2. Technique: partition -- the type a
    /// packet has, and every other. Oracle: observation: the loopback
    /// delivers a datagram addressed to this host.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "its tests send datagrams through the socket filters they judge (ci/raw-datagram-senders.tsv)"
    )]
    fn a_filter_keeps_a_packet_by_the_type_the_kernel_gave_it() {
        // Each type, the one a datagram on the loopback has kept -- to this
        // host -- and every other dropped: the sentinel after it, kept by a
        // filter of its own on the same socket, is what is read first.
        for (kind, kept) in [
            (PacketType::Host, true),
            (PacketType::Broadcast, false),
            (PacketType::Multicast, false),
            (PacketType::OtherHost, false),
            (PacketType::Outgoing, false),
        ] {
            let filter = Filter::new(&[
                Instruction::load(Size::Byte, 8),
                Instruction::jump_if_equal(0xee, 2, 0),
                Instruction::load_packet_type(),
                Instruction::jump_if_equal(kind.value(), 0, 1),
                Instruction::accept(),
                Instruction::reject(),
            ])
            .expect("a filter");
            let (receiver, at_receiver) = bound();
            super::attach_and_lock(&receiver, &filter).expect("attached");
            let (sender, _) = bound();
            crate::net::sendto(&sender, &[0x01], &at_receiver).expect("sent");
            crate::net::sendto(&sender, &[0xee], &at_receiver).expect("sent");
            let mut ready = [PollFd::new(&receiver, PollFlags::IN)];
            let within = Timespec {
                tv_sec: 30,
                tv_nsec: 0,
            };
            assert_eq!(crate::event::poll(&mut ready, Some(&within)), Ok(1));
            let mut buffer = [0_u8; 8];
            let (put, _) =
                crate::net::recv(&receiver, &mut buffer, RecvFlags::DONTWAIT).expect("received");
            let expected: &[u8] = if kept { &[0x01] } else { &[0xee] };
            assert_eq!(&buffer[..put], expected, "{kind:?}");
        }
        // Numbered as packet(7) numbers them.
        assert_eq!(
            [
                PacketType::Host,
                PacketType::Broadcast,
                PacketType::Multicast,
                PacketType::OtherHost,
                PacketType::Outgoing
            ]
            .map(PacketType::value),
            [0, 1, 2, 3, 4]
        );
    }

    proptest! {
        // More than the tier's count: each case is a few system calls, and
        // the programs the kernel refuses and takes are many kinds -- jumps
        // past the end, no answer last, either length bound.
        #![proptest_config(atomos_testkit::properties::with_cases(512))]

        /// Verifies: REQ-SYSCALL-2. Technique: property, differential. Oracle: reference.
        #[test]
        fn a_program_is_a_filter_exactly_where_the_kernel_takes_it(
            program in prop::collection::vec(instruction(), 0..12)
        ) {
            assert_eq!(
                Filter::new(&program).is_ok(),
                taken_by_the_kernel(&program).is_ok(),
                "{program:?}"
            );
        }

        /// Verifies: REQ-SYSCALL-2. Technique: property. Oracle: specification.
        #[test]
        #[expect(
            clippy::disallowed_methods,
            reason = "its tests send datagrams through the socket filters they judge (ci/raw-datagram-senders.tsv), and wait for them as a test of atomos-syscall's own, over the poll(2) it owns (ci/owners.tsv, decision 0149)"
        )]
        fn a_filter_keeps_a_datagram_whose_byte_it_matches_and_drops_the_rest(
            payload in prop::collection::vec(any::<u8>(), 1..24),
            at in 0_u16..32,
            value in any::<u8>(),
        ) {
            // A datagram socket's filter sees the UDP header, eight bytes,
            // before the payload. The filter keeps a datagram whose byte
            // `at` of the payload is `value`: one too short for it has no
            // such byte, and a load past the end drops it.
            let filter = Filter::new(&[
                Instruction::load(Size::Byte, 8 + at),
                Instruction::jump_if_equal(u32::from(value), 0, 1),
                Instruction::accept(),
                Instruction::reject(),
            ])
            .expect("a filter");
            let (receiver, at_receiver) = bound();
            super::attach_and_lock(&receiver, &filter).expect("attached");
            let (sender, _) = bound();
            let index = usize::from(at);
            let kept = payload.get(index) == Some(&value);
            // A datagram the filter keeps, sent after: what comes first is
            // the payload where it was kept, and this one where not.
            let mut sentinel = vec![0xee_u8; index + 2];
            sentinel[index] = value;
            crate::net::sendto(&sender, &payload, &at_receiver).expect("sent");
            crate::net::sendto(&sender, &sentinel, &at_receiver).expect("sent");
            // Waited for by poll(2): the loopback hands a datagram on
            // within the send, or very soon.
            let mut ready = [PollFd::new(&receiver, PollFlags::IN)];
            let within = Timespec { tv_sec: 30, tv_nsec: 0 };
            assert_eq!(crate::event::poll(&mut ready, Some(&within)), Ok(1));
            let mut buffer = [0_u8; 64];
            let (put, _) = crate::net::recv(&receiver, &mut buffer, RecvFlags::DONTWAIT).expect("received");
            let expected: &[u8] = if kept { &payload } else { &sentinel };
            assert_eq!(&buffer[..put], expected);
        }
    }
}

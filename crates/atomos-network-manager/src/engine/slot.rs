// SPDX-License-Identifier: Apache-2.0

//! The engine's descriptors, each at a number fixed before the engine
//! reads a byte of its link: its slot (research atomos-network-manager,
//! section 4.4, "a packet socket is not bound to its link for sending").
//!
//! The engine's seccomp filter knows a descriptor by its number alone --
//! a filter reads a call's arguments, never what a descriptor is --, so a
//! number must mean one thing for the engine's whole life. systemd hands
//! the connection to the reconciler at [`CONNECTION`] (`Accept=yes`, the
//! first descriptor a socket-activated service is given); the reconciler
//! hands each socket of the link beside its one call, named by its slot,
//! and the engine places each at its slot's number ([`place`]) before it
//! confines itself. From then on it can make no copy of a descriptor at
//! another number (no `dup`, `dup2` or `dup3` on its list, and `fcntl`
//! restricted to asking a descriptor's flags), so the descriptors its
//! filter allows a call on are the ones placed there.

use std::fmt;
use std::os::fd::OwnedFd;
use std::str::FromStr;

use atomos_syscall_process::Errno;

/// The connection the reconciler opened, at the first number systemd
/// hands a service (`SD_LISTEN_FDS_START`).
pub const CONNECTION: i32 = 3;

/// The standard error, which systemd connects to the journal: the one
/// stream the engine writes what it has to say to.
pub const JOURNAL: i32 = 2;

/// The first number a slot is at: above every descriptor the engine has
/// before it places its own -- the standard streams, the connection, and
/// the copies the kernel made of the handed descriptors at the lowest free
/// numbers --, so that a slot is free whatever the reconciler handed.
pub const FIRST: i32 = 16;

// Every slot above the connection and the journal, whatever the reconciler
// handed.
const _: () = assert!(FIRST > CONNECTION && FIRST > JOURNAL);

/// A slot of a descriptor the reconciler hands an engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Slot {
    /// The link's LLDP frames (IEEE 802.1AB): a packet socket bound to the
    /// link and to the protocol `0x88cc`, its filter keeping those frames
    /// alone, which the engine only receives on -- atomos sends no LLDP
    /// (decision 0085).
    Neighbours,
    /// A PPPoE line's discovery (RFC 2516 section 5): a packet socket bound
    /// to the link and to `ETH_P_PPP_DISC`, which the engine receives and
    /// sends whole frames on -- by the card it is bound to alone, naming no
    /// address ([`super::confinement`]).
    Discovery,
    /// A PPPoE line's session (RFC 2516 section 6): a packet socket bound
    /// to the link and to `ETH_P_PPP_SES`, its filter passing over the IPv4
    /// packets the kernel's unit carries, so that the engine reads and
    /// sends the session's PPP control packets as whole frames, by its card
    /// alone (decision 0145, item 2 as amended 2026-12-30).
    Session,
    /// A PPPoE line's unit, the `ppp` network card its sessions carry IP
    /// by: `/dev/ppp` made a unit by the reconciler, which the engine only
    /// asks how long nothing was received (`PPPIOCGIDLE`, the watch).
    Unit,
    /// A PPPoE line's secret, its password: a memory file sealed against
    /// every change, as the keyring answered the reconciler's request for
    /// the line's network's secret (roadmap M21.25, REQ-VAULT-138), which
    /// the engine reads before it confines itself and closes -- no call
    /// is allowed on it after.
    Secret,
}

impl Slot {
    /// Every slot.
    pub const ALL: [Self; 5] = [
        Self::Neighbours,
        Self::Discovery,
        Self::Session,
        Self::Unit,
        Self::Secret,
    ];

    /// The slots of a PPPoE line, in the order the reconciler hands them.
    pub const LINE: [Self; 4] = [Self::Discovery, Self::Session, Self::Unit, Self::Secret];

    /// Its number.
    #[must_use]
    pub const fn number(self) -> i32 {
        match self {
            Self::Neighbours => FIRST,
            Self::Discovery => FIRST + 1,
            Self::Session => FIRST + 2,
            Self::Unit => FIRST + 3,
            Self::Secret => FIRST + 4,
        }
    }

    /// The word the engine's interface names it by.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Neighbours => "neighbours",
            Self::Discovery => "discovery",
            Self::Session => "session",
            Self::Unit => "unit",
            Self::Secret => "secret",
        }
    }
}

impl fmt::Display for Slot {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.word())
    }
}

atomos_error::error! {
    /// A word no slot is named by.
    #[error("{0:?} names no slot of an engine")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct UnknownSlot(pub String);
}

impl FromStr for Slot {
    type Err = UnknownSlot;

    fn from_str(word: &str) -> Result<Self, UnknownSlot> {
        Self::ALL
            .into_iter()
            .find(|slot| slot.word() == word)
            .ok_or_else(|| UnknownSlot(word.to_owned()))
    }
}

/// `handed` placed at `slot`'s number, and the copy the kernel made when it
/// handed it over closed: the descriptor the engine works on from then on.
///
/// # Errors
///
/// What `atomos_syscall::io::dup_at_slot` answered: [`Errno::BUSY`] where
/// the slot is open already, a slot handed twice among them.
pub fn place(handed: OwnedFd, slot: Slot) -> Result<OwnedFd, Errno> {
    let placed = atomos_syscall::io::dup_at_slot(&handed, slot.number());
    drop(handed);
    placed
}

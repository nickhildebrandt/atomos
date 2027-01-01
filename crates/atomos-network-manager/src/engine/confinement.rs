// SPDX-License-Identifier: Apache-2.0

//! The engine's confinement: the layers of decision 0139 every program of
//! atomos's that reads untrusted input lays on itself -- its limits, no new
//! privileges, a Landlock domain with no path and a seccomp allow-list --,
//! by `atomos-confinement`, the one mechanism, with the allow-list keyed by
//! the engine's slots (roadmap M21.6).
//!
//! **What a packet socket is kept from.** The kernel binds a packet socket
//! to its card for what it hears, never for what it sends: `sendto(2)` and
//! `sendmsg(2)` with an address send by the card the address names, and
//! `bind(2)` binds it to another, neither needing a capability once the
//! socket is made (`packet_snd` in `net/packet/af_packet.c`; measured by
//! this crate's `tests/engine.rs`). A compromised engine holding one could
//! put frames onto any link of the machine, past the firewall. Its filter
//! therefore lets it make no `bind`, `connect`, `sendmmsg` or `setsockopt`
//! at all; `sendto` only on a PPPoE line's discovery and session slots and
//! naming no address -- its fifth and sixth arguments nought, so that the
//! frame leaves by the card the socket is bound to (`packet_snd` takes the
//! bound card where no address is named), roadmap M21.9 --; `ioctl` only on
//! a line's unit and only to ask how long it received nothing
//! (`PPPIOCGIDLE`); `sendmsg` on its connection alone and `write` on its
//! journal alone -- the numbers of [`super::slot`]: the
//! connection and the journal where systemd hands them, the slots where the
//! engine placed them, each holding one descriptor for the engine's whole
//! life, as `fcntl` is allowed only to ask a descriptor's flags and no call
//! copies one --, so that the sockets of its slots are only read from. The
//! reconciler hands descriptors beside its one call alone, and takes none
//! from an engine: a compromised engine that closed its journal would
//! otherwise find a later descriptor at that number.
//!
//! The list is `data/engine-system-calls`, compiled in: the calls the
//! engine's trace by `atomos_confinement::trace` shows it making once
//! confined, and a margin, each with its reason, of calls a run may make
//! that the trace need not show. An engine handed a line's three slots
//! adds `data/engine-line-system-calls` and the line's restrictions to it;
//! an engine of a link's neighbours may make none of a line's calls -- the
//! list is keyed by the slots its call hands it (roadmap M21.6). Beside
//! them, `data/engine-start-system-calls`
//! is every call the engine makes from its start -- its program loaded, its
//! confinement laid -- which its unit's own filter, the second wall, must
//! allow (`atomos_modules::network_engines`).

use atomos_confinement::layers::Limits;
use atomos_confinement::system_calls::{AllowList, Condition, Restricted, Restriction};
use atomos_syscall::seccomp::{Argument, SystemCall};

use super::slot::{CONNECTION, JOURNAL, Slot};

/// The engine's limits: its address space 64 MiB -- the program's own
/// mappings, the reconciler's whole binary among them, and above them the
/// most the engine holds: a full table of neighbours each told by the
/// fullest frame (three texts of 255 octets, or the most management
/// addresses a frame holds), a turn's frames, and its replies queued up to
/// [`super::serve::UNSENT`]. `tests/engine.rs` measures that worst case,
/// 8.5 to 8.7 MiB in six runs of the test's own program on 2026-12-25,
/// and holds it below half the limit --; no file grown; the standard streams, the connection
/// and its slots, below 32 descriptors; and a day of processor time, a
/// backstop the link's traffic never reaches.
pub const LIMITS: Limits = Limits {
    address_space: 64 << 20,
    file_size: 0,
    descriptors: 32,
    processor_seconds: 24 * 60 * 60,
};

/// The engine's list of system calls, compiled in.
pub const SYSTEM_CALLS: &str = include_str!("../../data/engine-system-calls");

/// The calls a line's engine makes beside [`SYSTEM_CALLS`], compiled in:
/// its list's only where its call hands it a line's slots.
pub const LINE_SYSTEM_CALLS: &str = include_str!("../../data/engine-line-system-calls");

/// Every system call the engine makes from its start -- its program
/// loaded, its confinement laid, and then its list's -- as its trace shows
/// them, one name a line: what its unit's filter is held to allow. Traced
/// on the test's own program in the engine's mode, which connects to its
/// socket by path where systemd hands the program its connection, so that
/// `socket` and `connect` stand beside the program's own. Not compiled
/// into what the engine runs; its unit's oracle reads it.
pub const START_SYSTEM_CALLS: &str = include_str!("../../data/engine-start-system-calls");

atomos_error::error! {
    /// Why the engine's list could not be made.
    #[derive(Debug)]
    pub enum Error {
        /// The list did not read.
        #[error("the engine's list of system calls does not read")]
        List(#[source] atomos_confinement::system_calls::Error),
        /// A call it restricts is not one Linux 6.12 knows.
        #[error("the engine's list restricts a call Linux 6.12 does not know")]
        Unknown(#[source] atomos_syscall::seccomp::Unknown),
        /// Its restrictions were refused.
        #[error("the engine's restrictions were refused")]
        Restricted(#[source] Restricted),
    }
}

/// A descriptor's number, or a command's -- each a constant of nought or
/// above --, as a filter reads the argument.
fn descriptor(number: i32) -> u64 {
    u64::from(number.unsigned_abs())
}

/// Whether `slots` are a line's: each of [`Slot::LINE`] among them.
fn lined(slots: &[Slot]) -> bool {
    Slot::LINE.iter().all(|slot| slots.contains(slot))
}

/// The calls an engine handed `slots` makes restricted by their arguments:
/// `sendmsg` on its connection alone, `write` on its journal alone, `fcntl`
/// only to ask a descriptor's flags (`F_GETFD`) -- which the standard
/// library does before it closes one in a build with debug assertions --,
/// never to copy one to another number; and, where `slots` are a line's,
/// `sendto` on its discovery and session slots alone, naming no address,
/// and `ioctl` on its unit alone, asking how long it received nothing.
///
/// # Errors
///
/// [`Error::Unknown`], which the tests rule out.
pub fn restrictions(slots: &[Slot]) -> Result<Vec<Restriction>, Error> {
    let on = |name: &str, conditions: &[(Argument, &[u64])]| -> Result<Restriction, Error> {
        Ok(Restriction {
            call: name.parse::<SystemCall>().map_err(Error::Unknown)?,
            conditions: conditions
                .iter()
                .map(|(argument, values)| Condition {
                    argument: *argument,
                    values: values.iter().copied().collect(),
                })
                .collect(),
        })
    };
    let mut restricted = vec![
        on("sendmsg", &[(Argument::First, &[descriptor(CONNECTION)])])?,
        on("write", &[(Argument::First, &[descriptor(JOURNAL)])])?,
        on(
            "fcntl",
            &[(Argument::Second, &[descriptor(atomos_syscall::io::F_GETFD)])],
        )?,
    ];
    if lined(slots) {
        restricted.push(on(
            "sendto",
            &[
                (
                    Argument::First,
                    &[
                        descriptor(Slot::Discovery.number()),
                        descriptor(Slot::Session.number()),
                    ],
                ),
                (Argument::Fifth, &[0]),
                (Argument::Sixth, &[0]),
            ],
        )?);
        restricted.push(on(
            "ioctl",
            &[
                (Argument::First, &[descriptor(Slot::Unit.number())]),
                (Argument::Second, &[atomos_syscall::ppp::GET_IDLE_REQUEST]),
            ],
        )?);
    }
    Ok(restricted)
}

/// The list of an engine handed `slots`: [`SYSTEM_CALLS`] read -- and
/// [`LINE_SYSTEM_CALLS`] beside it, where `slots` are a line's -- and
/// [`restrictions`] laid on it.
///
/// # Errors
///
/// [`Error`]; the tests read the lists, so that none that fails ships.
pub fn allow_list(slots: &[Slot]) -> Result<AllowList, Error> {
    let list = AllowList::read(SYSTEM_CALLS).map_err(Error::List)?;
    let list = if lined(slots) {
        let line = AllowList::read(LINE_SYSTEM_CALLS).map_err(Error::List)?;
        AllowList::of(list.entries().iter().chain(line.entries()).cloned())
    } else {
        list
    };
    list.restricted(restrictions(slots)?)
        .map_err(Error::Restricted)
}

// SPDX-License-Identifier: Apache-2.0

//! The units of the atomos Network Manager's engines (roadmap M21.6): the
//! socket its reconciler connects to, and the template systemd starts an
//! engine of for each connection (`Accept=yes`) -- each instance one link's
//! parser of what anyone on that link sends, confined twice: by its unit,
//! and by itself (`atomos_network_manager::engine::confinement`).
//!
//! Each directive is derived from what the engine does:
//!
//! - **Its connection at descriptor 3, and nothing at its standard
//!   streams.** systemd hands an `Accept=yes` instance its connection as
//!   the first descriptor it hands a service (`LISTEN_FDS=1`); the engine's
//!   seccomp filter knows its connection by that number alone, so the
//!   connection is never also its standard input or output
//!   ([`Answers::ByItsDescriptor`]). What it says goes to its standard error,
//!   which systemd connects to the journal.
//! - **A user of the moment** (`DynamicUser=yes`): it owns no file, so
//!   nothing it leaves outlasts it, and no account is written for it.
//!   systemd names the user after the template, so the engines of a
//!   machine's links share it; what keeps one link's engine from another's
//!   is its own filter, which holds no call that signals, traces or reads
//!   another process, opens a file or makes a socket.
//! - **No capability and no network.** The reconciler makes the link's
//!   sockets, with `CAP_NET_RAW`, and hands them in; the engine makes no
//!   socket (`RestrictAddressFamilies=none`) and runs in a network namespace
//!   of its own (`PrivateNetwork=yes`): a socket keeps the namespace it was
//!   made in, so a handed packet socket hears its card from there --
//!   measured by `atomos-network-manager`'s `tests/engine.rs`, whose
//!   engines run so.
//! - **Its bounds.** Its memory throttled above its need, and ended at the
//!   address space its own limits allow it, its descriptors at the count they allow, one task -- the
//!   one thread its confinement asks for.
//! - **Its calls.** The baseline's `@system-service` -- whose `@default`
//!   holds `@sandbox`, the Landlock and seccomp calls the engine confines
//!   itself by, and `prlimit64`, which it lowers its limits by -- with
//!   `@privileged` and `@resources` refused: a second wall around the
//!   engine's own list, which allows every call the engine makes from its
//!   start, its list's and its confinement's (`START_SYSTEM_CALLS`, traced
//!   as the list is).
//! - **As many connections as engines run, twice over**: one for each
//!   link that hears neighbours, and one for an engine started again while
//!   the instance before it still ends.

use atomos_config::layers::Layer;
use atomos_program_manifest::{Kind, Limits, Network, ProgramManifest, Restart, SystemCalls};

use crate::systemd::{Accepting, Address, Answers, Service};

/// The engines' unit's name, and its socket's: the template is
/// `atomos-network-manager-engine@.service`, the name the claims ask it by.
pub const UNIT: &str = atomos_config::expectations::ENGINE_UNIT;

/// Where the engines' socket is: the program's
/// `engine::interface::SOCKET`, which the reconciler connects to -- named
/// here as the modules name a program's places, and held to the program's
/// by `tests/network_engines.rs`. Its directory is the socket unit's own,
/// which systemd makes as it listens (`DirectoryMode=0755`) and nothing
/// takes away: never the reconciler's runtime directory, which systemd
/// takes away whenever the reconciler stops, leaving the socket listening
/// where no connection finds it.
pub const SOCKET: &str = "/run/atomos-network-manager-engine/de.ts13.atomos.NetworkManager.Engine";

/// The most memory an engine may hold, in MiB: the address space its own
/// limits allow it (the program's `engine::confinement::LIMITS`), held to
/// them by `tests/network_engines.rs`.
pub const MEMORY: u64 = 64;

/// What an engine needs at most, in bytes: one thread that parses one
/// message of its link's protocols at a time, and its program's pages, what
/// its unit is throttled above with a quarter to spare (decision 0411 item
/// 8), below the end of [`MEMORY`] that bounds what a hostile device of its
/// link can make it hold. From what it does; the claim
/// `memory:within-bounds` reads its peak against it on every run.
const HELD: u64 = 8 << 20;

/// The most descriptors an engine may hold open: the count its own limits
/// allow it, held to them likewise.
pub const DESCRIPTORS: u32 = 32;

/// The engines' units on a machine whose reconciler runs as `account` and
/// hears neighbours on `links` links: their socket, the reconciler's
/// alone to connect to, and the template of an engine -- in the network's
/// layer, as the links are (decision 0152).
#[must_use]
pub fn unit(account: &str, links: usize) -> Service {
    let connections = u32::try_from(links.max(1).saturating_mul(2)).unwrap_or(u32::MAX);
    let program = ProgramManifest {
        kind: Kind::Exec,
        // An engine that ends is started again by the reconciler's next
        // connection, after its wait: never by systemd.
        restart: Restart::Never,
        private_devices: true,
        refused_calls: vec![SystemCalls::Privileged, SystemCalls::Resources],
        limits: Limits {
            files: Some(DESCRIPTORS),
            ..Limits::ended(
                HELD,
                MEMORY << 20,
                "the protocols' messages any device of its link sends",
                1,
            )
        },
        ..ProgramManifest::new(
            UNIT,
            "Serve one link's protocols for the atomos Network Manager",
        )
        .running(&[atomos_programs::NETWORK_MANAGER.path, "engine"])
        .reaching(Network::None)
    };
    Service {
        accepting: Some(Accepting {
            at: Address::Path {
                path: SOCKET.to_owned(),
                account: account.to_owned(),
            },
            connections,
            together: None,
            answers: Answers::ByItsDescriptor,
        }),
        ..Service::declared(program).in_layer(Layer::Network)
    }
}

// SPDX-License-Identifier: Apache-2.0

//! PipeWire's native protocol as atomos speaks it ([decision
//! 0332](../../../docs/decisions/0332-atomos-pipewire-the-one-native-protocol-client.md)):
//! SPA's POD read and written, bounded and checked in full ([`pod`]); the
//! protocol's messages, their header and their footer ([`message`]); the
//! methods and events of the core, the registry, a client, a node, a link,
//! a port, a device, a factory and a metadata object ([`protocol`]); an
//! object's properties ([`properties`]); the parameters a session policy
//! reads and sets -- a device's profiles and routes, a node's volumes and
//! ports, its commands ([`param`]); a client's permissions
//! ([`permissions`]); a client's view of the registry ([`registry`]); a
//! client on the caller's thread ([`connection`]) that reads the registry,
//! reads and sets a client's permissions, makes objects in the daemon
//! through its factories and destroys them, enumerates and sets an
//! object's parameters, sends a node its commands and sets the keys of a
//! metadata object -- waiting for each answer, or posting its calls
//! without a wait; and the person's sound as the settings daemon reads
//! and changes it ([`sound`], decision 0241 as amended 2026-12-29; the
//! Settings in 03-pipewirestream).
//!
//! ## Why it is a crate of its own
//!
//! Setting another client's permissions on the daemon's objects --
//! `Client::UpdatePermissions` -- exists in PipeWire's native protocol
//! alone: PipeWire's `PulseAudio` server has no such thing. The access
//! agent that holds a confined app's sight of the camera and the
//! microphone to the person's grant (decision 0274) is
//! a client of this protocol, and so the one client of it atomos has: no
//! binding to `libpipewire-0.3` (a C library, which comes in by the
//! owner's decision alone), and no second client beside this one: the
//! settings daemon reads and sets the person's sound through it too, not
//! through PipeWire's `PulseAudio` server, and the Settings move onto it
//! in 03-pipewirestream (the owner, 2026-12-29: one client to PipeWire).
//!
//! A session policy -- which devices there are, with which profile and
//! route, which stream is linked to which sink, which sink is the default
//! -- is a client of this protocol too. It hosts each sound card in its
//! own process (the owner's D-20261229-1411) and exports it to the daemon
//! through its `client-device` factory, as WirePlumber does
//! ([`client_device`], [`connection::Connection::export_device`]): every
//! client then sees the card as a device of the daemon's and enumerates
//! and sets its profiles and routes through the daemon, which hands each
//! call to the policy.
//!
//! It depends on nothing of this project but the kernel's interface and
//! the one JSON, which the `default` metadata's values are written in; the
//! codec -- [`pod`], [`message`], [`protocol`], [`properties`], [`param`]
//! -- is pure, and so is [`sound`]'s model, and only [`connection`] makes a
//! system call. Under the feature `scripted`, which a dev-dependency alone
//! turns on and no program enables, `scripted` is the daemon a test
//! scripts, the one every crate's tests share.
//!
//! ## The standard
//!
//! PipeWire 1.4's native protocol, version 3, as its documentation
//! (`doc/dox/internals/protocol.dox`) describes it and its reference
//! implementation (`src/modules/module-protocol-native/`) speaks it, and
//! SPA's POD as `spa/include/spa/pod/pod.h` lays it out. Each module says
//! where it follows the reference implementation and where it refuses
//! more than it does.

#![forbid(unsafe_code)]

pub mod client_device;
pub mod connection;
pub mod message;
pub mod param;
pub mod permissions;
pub mod pod;
pub mod properties;
pub mod protocol;
pub mod registry;
#[cfg(feature = "scripted")]
pub mod scripted;
pub mod sound;

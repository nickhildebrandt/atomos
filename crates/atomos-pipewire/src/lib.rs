// SPDX-License-Identifier: Apache-2.0

//! PipeWire's native protocol as atomos speaks it ([decision
//! 0332](../../../docs/decisions/0332-atomos-pipewire-the-one-native-protocol-client.md)):
//! SPA's POD read and written, bounded and checked in full ([`pod`]); the
//! protocol's messages, their header and their footer ([`message`]); the
//! methods and events of the core, the registry, a client, a node, a link
//! and a port ([`protocol`]); an object's properties ([`properties`]); a
//! client's permissions ([`permissions`]); a client's view of the
//! registry ([`registry`]); a synchronous client on the caller's thread
//! ([`connection`]) that reads the registry and reads and sets a client's
//! permissions; a client node's methods and events ([`client_node`]); and
//! a video stream the client produces through one ([`stream`]), the
//! compositor's screen casts.
//!
//! ## Why it is a crate of its own
//!
//! Setting another client's permissions on the daemon's objects --
//! `Client::UpdatePermissions` -- exists in PipeWire's native protocol
//! alone: PipeWire's `PulseAudio` server, which the Settings and the
//! shell's volume speak through `atomos-pulseaudio` (decision 0241), has
//! no such thing. The access agent that holds a confined app's sight of
//! the camera and the microphone to the person's grant (decision 0274) is
//! a client of this protocol, and so the one client of it atomos has: no
//! binding to `libpipewire-0.3` (a C library, which comes in by the
//! owner's decision alone), and no second client beside this one.
//!
//! It depends on nothing of this project but the kernel's interface; the
//! codec -- [`pod`], [`message`], [`protocol`], [`properties`],
//! [`client_node`] -- is pure, and only [`connection`] and [`stream`] make
//! a system call: the stream maps the memory the daemon shares and wakes
//! the nodes after it through `atomos-syscall`.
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

pub mod client_node;
pub mod connection;
pub mod message;
pub mod permissions;
pub mod pod;
pub mod properties;
pub mod protocol;
pub mod registry;
pub mod stream;

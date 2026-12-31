// SPDX-License-Identifier: Apache-2.0

//! The D-Bus protocol as atomos speaks it ([decision
//! 0150](../../../docs/decisions/0150-atomos-dbus.md)): its types and
//! signatures, values written and read in either byte order and held to the
//! wire's rules in full, messages and their headers, the grammars of names,
//! paths, match rules and bus addresses, SASL's `EXTERNAL` authentication
//! from both ends -- the codec atomos's own broker and its clients share
//! --, a bus's service files, which make a name activatable ([`service`]),
//! and a synchronous client ([`connection`]) for every atomos program that
//! links no GLib, with its connection to a peer without a bus
//! ([`peer_to_peer`]), its one follower of a name's owner ([`owner`]), and
//! its wait for a bus's socket to listen, for a program that starts before
//! its bus -- sd-bus's "watch bind", by inotify(7)
//! (`atomos_syscall::net::listening`); objects served from their
//! descriptions ([`description`], [`served`]) -- `Introspectable`,
//! `Properties` and the specification's refusals answered by the crate --;
//! and, for a program that runs atomos's event loop, a connection as the
//! loop's source, which no wait sleeps over while it holds a message read
//! already (`waiting`), and driven by the loop without a wait (`dispatch`):
//! calls answered to callbacks by their deadlines, subscriptions, objects
//! served, a name's owner and a remote object's properties followed (the
//! `event-loop` feature). The two drivers share one way: the wire, its
//! answer to `Peer`, which every connection gives itself, the judging of an
//! answer, a served object's answers and the owner's follower are the same
//! code.
//!
//! ## Why it is a crate of its own
//!
//! The owner decided on 2026-12-20 that atomos's own broker replaces
//! `dbus-daemon` on every bus, the per-app policy inside it. The broker
//! parses what every client sends, and a client parses what the broker
//! sends: two sides of one grammar, which is written once, fuzzed once and
//! shared, rather than a broker's parser beside a client library's.
//! GLib's processes keep GDBus, the one stack GTK forces; every other
//! atomos program speaks D-Bus through this crate, and none through
//! libdbus or zbus (decision 0041, amended by decision 0150).
//!
//! It depends on nothing of this project but the kernel's interface, the
//! one crate whose calls reach a socket's descriptors, the one namespace,
//! whose typed name is what a program asks the bus for ([decision
//! 0319](../../../docs/decisions/0319-every-name-atomos-coins-is-built-from-one-namespace.md)),
//! the one reading of who is at a socket's other end (`atomos-peer`, which
//! a server judges its peer by), and, under the `event-loop` feature alone,
//! the one event loop, a source of which a connection is
//! (`waiting::Source`): a crate whose program runs no loop does not turn it
//! on. The codec itself is pure -- no process, no file, no clock -- and
//! only [`connection`], the wait it opens a bus with
//! (`atomos_syscall::net::listening`) and [`peer_to_peer`] make a system
//! call.
//!
//! ## The standard
//!
//! The D-Bus Specification, version 0.43 (2024), protocol version 1. What
//! the reference implementation, `dbus-daemon` 1.16, refuses, this crate
//! refuses too, and each module says where it follows it; where the spec
//! asks a reader to pass something over -- an unknown header field, an
//! unknown flag -- it is passed over and not kept.

#![forbid(unsafe_code)]

pub mod address;
pub mod authentication;
pub mod availability;
pub mod connection;
pub mod description;
#[cfg(feature = "event-loop")]
pub mod dispatch;
pub mod errors;
pub mod marshalling;
pub mod matching;
pub mod message;
pub mod names;
pub mod owner;
pub mod peer_to_peer;
pub mod served;
pub mod service;
pub mod signature;
pub mod specified;
pub mod value;
#[cfg(feature = "event-loop")]
pub mod waiting;

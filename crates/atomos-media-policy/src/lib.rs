// SPDX-License-Identifier: Apache-2.0

//! `atomos-media-policy`: atomos's sound session policy on PipeWire's
//! daemon, in place of WirePlumber (decision 0332, D-20261229-1411).
//!
//! PipeWire moves sound; which device is open, with which profile and
//! route, which stream goes where, which sink is the default and when a
//! device may sleep is a session manager's to say
//! (`doc/dox/internals/session-manager.dox`). The policy says it for the
//! person at a seat's screen, from rules of its own build, never from a
//! file the person may write (decision 0332's reason against WirePlumber's
//! scripts):
//!
//! - [`cards`]: which sound cards the machine has, as the kernel says it;
//! - [`cameras`]: which cameras the machine has, as the kernel and udev
//!   say it, and the node of SPA's V4L2 source each is made as, named as
//!   WirePlumber names it;
//! - [`names`]: what a card and its nodes are called, as WirePlumber
//!   names them, so that what a program kept still finds them;
//! - [`nodes`]: the properties of a card's node as the daemon's adapter
//!   makes it, named, ranked and described as WirePlumber does;
//! - [`profiles`]: a hosted card's profile and routes, the person's
//!   choice of each kept and given back once the card comes again;
//! - [`defaults`]: the session's default sink and source, the person's
//!   choice where it is there, else the best there is;
//! - [`links`]: where a stream goes, moved when its node goes, and its
//!   ports linked channel to channel;
//! - [`idle`]: which node is put to sleep, and when;
//! - [`graph`]: the daemon's graph as the policy holds it, and what the
//!   policy asks of the daemon after each change, out of the four above;
//! - [`seat`]: whether the person's session is the one at its seat's
//!   screen, as logind says it -- the cards are taken only then;
//! - [`choices`]: what the person chose, kept in the policy's state
//!   directory and given back.
//!
//! Each of these is a decision over what the policy holds, with no system
//! call, tested against a model; [`service`] hears the daemon, SPA's loop,
//! the kernel and the login manager, and does what they decide. Its words,
//! none but `--help` and `--version`, are read by its tree
//! ([`command_line`]) before anything starts.

#![forbid(unsafe_code)]

pub mod cameras;
pub mod cards;
pub mod choices;
pub mod command_line;
pub mod defaults;
pub mod graph;
pub mod idle;
mod journal;
pub mod links;
pub mod names;
pub mod nodes;
pub mod profiles;
pub mod seat;
pub mod service;

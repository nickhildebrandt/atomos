// SPDX-License-Identifier: Apache-2.0

//! A program's data between its versions (decision 0428): lists a program
//! reads that change faster than atomos releases -- the browser's filter
//! lists and its lists of dangerous sites first -- fetched by the one
//! fetcher every program's data is fetched by, `atomos-feeds data
//! <program>`, never by a service of atomos's own (D-20261227-1526-9: no
//! server of ours, and no key that signs daily).
//!
//! - [`catalogue`]: each list a row -- its publisher and source, how often it
//!   may be asked, and its licence as read at its publisher's page, with
//!   the two marks a licence gives or withholds: whether the list may be
//!   passed on, and whether it may be derived from. A row atomos takes is
//!   passed on and derived from, and its licence allows both, which the
//!   catalogue's own constant checks as it is compiled.
//! - [`expires`]: how long a list says it is current (`! Expires:`), never
//!   asked more often than hourly.
//! - [`step`]: what turns a program's lists into what it reads -- a typed
//!   compile step and its gate for each kind of list, registered by the
//!   block that brings it -- and the checks every list is held to before.
//! - [`set`]: the lists and what they compile to as one set on the disk,
//!   swapped whole in one step, the last good set kept where a gate is red.
//! - [`run`]: one run for one program: each list asked where it is due, of
//!   the project's router where the machine has one and of its publisher
//!   where it has none, then compiled, gated and swapped.
//! - [`signed`]: the run of a program whose lists are signed collections
//!   of Remote Settings ([`catalogue::Kind::Changeset`]) -- the machine's
//!   revocation list, written of Mozilla's OneCRL and CRLite (decision
//!   0415) -- through the same origin, directory and set: each changeset
//!   taken where its publisher's signature holds, its attachments held to
//!   their signed digests, and the list compiled of them.
//! - [`mozilla`]: what the machine takes of Mozilla's two collections and
//!   the list it writes of them; where each file is at Mozilla, and the
//!   name the set keeps it under.
//!
//! **Where a list comes from.** Behind a project's router no machine is to
//! ask a publisher: the router fetches every list the catalogue takes and
//! keeps the last good version of each as published (`--serving`), and is
//! to serve those to the project's machines by a route of atomos-edge
//! (06-edge), which does not exist yet; a machine outside any project
//! fetches for itself through the same code. Each machine compiles and
//! gates what it reads itself: no list is changed on its way, and nothing
//! is signed by a key of atomos's.
//!
//! **What vouches for a list.** No publisher signs its list. A list is taken
//! over HTTPS from the host its publisher publishes it on, checked against
//! the machine's certificates, and held to its checks and its kind's gate;
//! the router's copy is to reach a machine over the project's own
//! authenticated connection (07-edgecertificates) -- until then a machine
//! checks the router's certificate against its own certificates, as any
//! host's.
//! A publisher's host that serves a hostile list is not detected by
//! anything but the checks and the gate: the limit decision 0428 states.

pub mod catalogue;
pub mod expires;
pub mod mozilla;
pub mod run;
pub mod set;
pub mod signed;
pub mod step;

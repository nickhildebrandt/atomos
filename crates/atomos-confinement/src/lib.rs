// SPDX-License-Identifier: Apache-2.0

//! The confinement of the atomos Desktop's helpers (decision 0139): a
//! program of atomos's own that a desktop program starts to do one piece of
//! work on input it must not trust -- an archive read, an image decoded --
//! and that can reach nothing but what it is handed. The atomos Network
//! Manager's engines, which parse what a link's parties send, confine
//! themselves by the same layers, their allow-list restricting some calls
//! by their arguments (decision 0139 as amended 2026-12-24, roadmap M21.6).
//!
//! Two sides, one mechanism (the first slice of the per-app confinement of
//! roadmap M22.3, never a second one):
//!
//! - **The parent** starts the helper through [`launch`]: `pidfd_spawn(3)`
//!   with an explicit map of descriptors -- its table holds those and no
//!   other -- an environment its parent writes whole, no signal blocked,
//!   and a pidfd it is waited for and ended by. No shell, no `PATH`, no `Command` (CONTRIBUTING
//!   §3's clause for this mechanism).
//! - **The helper** confines itself through [`layers`] before it reads a
//!   byte of its work, in an order each layer needs of the one before: its
//!   limits (memory, a file's size, descriptors, processor time, no dump)
//!   and the end of its starting thread's sending `SIGKILL`, no new
//!   privileges and no dump of its memory, a Landlock domain with no path,
//!   no TCP port and its abstract sockets and signals scoped to itself, and
//!   last a seccomp filter that lets through the calls on its list alone
//!   and ends the process at any other. A helper that cannot lay a layer
//!   ends.
//!
//! What a parent and its child say passes through [`channel`], a channel
//! of records over a `SOCK_SEQPACKET` pair with descriptors beside a
//! record, each bound the channel's owner states; what is larger than a
//! record travels as a memory file [`sealed`] by its sender, read whole by
//! its receiver only with every seal. The browser's surface and its engine
//! host speak over them too (roadmap M22.701).
//!
//! A helper's list is [`system_calls`]' file, made from a [`trace`] of the
//! helper doing its work: every call it made after it confined itself, as
//! a listener of a seccomp filter saw them, on the same kernel and C
//! library an image runs. A call the helper starts to make that its list
//! does not hold fails its tests until the list is made again
//! (`ATOMOS_BLESS=1`) and the change is read.
//!
//! The same layers confine a **program action** of the build ([`program`],
//! roadmap M15.93): a program whose code atomos did not write -- a
//! package's maintainer scripts, a recipe's tools, a project's command --
//! run in the build sandbox. Its domain grants reading the tree and writing
//! where the action writes, and its filter is a deny filter: no list can be
//! traced of programs that are not atomos's, so every call runs but the
//! ones that reach past the sandbox, which are answered as calls the kernel
//! does not have.
//!
//! What no confined program may map -- memory it could run -- is asked of
//! the kernel one way, [`runnable`], by the breakers and the image's claim.
//!
//! A seccomp filter's listener answers a call one way, [`notify`]: a trace
//! notes each call and lets it run; the build sandbox answers the calls
//! that name the machine in the kernel's place (roadmap M24.72).

#![forbid(unsafe_code)]

pub mod channel;
pub mod launch;
pub mod layers;
pub mod notify;
pub mod program;
pub mod runnable;
pub mod sealed;
pub mod system_calls;
pub mod trace;

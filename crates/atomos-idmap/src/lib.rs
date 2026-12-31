// SPDX-License-Identifier: Apache-2.0

//! The map service of a person's user namespaces (decision 0298 §6, as
//! amended 2026-12-27; decision 0325 point 7): the one privileged party
//! that writes a map of more than the writer's own id, which the kernel
//! writes only for a writer holding `CAP_SETUID` (`CAP_SETGID`) in the
//! namespace's parent and privileged over the namespace
//! (`user_namespaces(7)`). No program of an atomos image carries a set-ID bit
//! or a file capability (decision 0325), so this is a service: its socket
//! unit starts an instance for each connection (`Accept=yes`), under an
//! account of its own whose unit grants it `CAP_SETUID` and `CAP_SETGID`
//! alone -- no root, no `CAP_DAC_OVERRIDE`, no `CAP_SYS_ADMIN` (measured,
//! study subordinateids §2) -- and it ends once it has answered: nothing
//! runs between requests.
//!
//! It writes, for any process of the caller's whose user namespace is the
//! caller's, a direct child of the machine's first and not yet mapped, the
//! caller's own id and the range `/etc/subuid` or `/etc/subgid` records
//! for them; never the machine's root, never another's id. Its client is
//! `newuidmap` and `newgidmap` (`atomos_idmap_interface::client`), which
//! every rootless tool executes by name.
//!
//! **What it is trusted with.** The judgement of the map
//! ([`judgement`]) is equivalent to root if it errs: a map that named
//! `disk`'s group or another person's user would give the caller that
//! group's or that person's files. It is small, typed, property-tested and
//! fuzzed, and the one way to a map the service writes. Around it, each
//! instance is confined for its one caller ([`confinement`]): an instance
//! taken over can take no id but the caller's, open nothing outside
//! `/proc` and reach no other process -- but it holds `CAP_SETUID` and
//! `CAP_SETGID`, and could write any map into a namespace of the caller's,
//! the whole range of ids among it. The confinement narrows what a taken
//! instance reaches to the caller's own namespaces; the judgement and the
//! reader of the call before it alone keep those maps the caller's.
//!
//! - [`judgement`]: the caller, the record and the map, pure.
//! - [`confinement`]: the instance's layers and its list of calls.
//! - [`instance`]: one connection served, step by step.
//!
//! The program is `src/main.rs`; this library is what it and its own tests
//! link (§5d rule 4).
//!
//! ```
//! use atomos_idmap::judgement::ADMISSION;
//! use atomos_peer::{Refusal, Roots, judged_process};
//!
//! // The machine's root is never a caller: its namespaces need no service.
//! let root = judged_process(0, std::process::id(), &Roots::machine(), ADMISSION);
//! assert!(matches!(root, Err(Refusal::Unadmitted { uid: 0, .. })));
//! ```

#![forbid(unsafe_code)]

pub mod confinement;
pub mod instance;
pub mod judgement;

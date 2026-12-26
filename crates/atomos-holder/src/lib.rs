// SPDX-License-Identifier: Apache-2.0

//! `atomos-holder`, the node agent of the volumes atomos replicates
//! (decision 0127; roadmap M5.114): on every server of a site's cluster, the
//! one Lease of each workload whose volume has a copy on the machine held by
//! `atomos-replication`'s rules -- its belief on the boot clock, its fence
//! a watchdog's interval before the belief ends -- and the actions those
//! rules return carried out, by two processes: one that holds, with the
//! network to the API server and no privilege, under systemd's watchdog,
//! and the fence, with no network, which kills a pod's control group and
//! confirms it, or resets the machine (§12b: no network beside a kernel
//! privilege).
//!
//! The library is what the program, its tests and the fuzz target
//! `read_holder_fence_request` link: the guard Lease's contract
//! ([`guard`]), the ticks' schedule ([`schedule`]), the fence and its
//! protocol ([`fence`]), the decisions around the agents ([`held`]) and the
//! program's roles ([`program`]).
//!
//! ```
//! use atomos_holder::fence::{Reply, Request};
//! use atomos_kubernetes::pod::Uid;
//!
//! let uid = Uid::read("7c9d1e5a-0b6f-4c3a-9a51-2f7e0c1d2b3a").expect("a uid");
//! // Each kill confirmed by five seconds of the boot clock, or a reset.
//! let request = Request::Fence {
//!     uids: vec![uid],
//!     deadline: std::time::Duration::from_secs(5),
//! };
//! assert_eq!(Request::read(&request.written()), Ok(request));
//! assert_eq!(Reply::read(b"S"), Ok(Reply::Stopped));
//! assert_eq!(Reply::read(b"A"), Ok(Reply::Absent));
//! ```

#![forbid(unsafe_code)]

pub mod fence;
pub mod guard;
pub mod held;
pub mod program;
pub mod schedule;

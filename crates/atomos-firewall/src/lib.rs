// SPDX-License-Identifier: Apache-2.0

//! `atomos-firewall`, the kernel owner of the packet filter (roadmap
//! M21.19; the owner's A-9 of 2026-12-18: "atomos-firewall alone owns the
//! tables"): the one process whose socket `nf_tables` lets change the
//! table of atomos. The table is declared owned (`NFT_TABLE_F_OWNER`), so
//! the kernel refuses every change of it from any other socket -- root's
//! `nft` among them -- and persistent (`NFT_TABLE_F_PERSIST`), so that it
//! outlives the process and the next owner adopts it with its elements.
//! Between the two the table is orphaned, and the kernel guards an orphan
//! no more: any socket with `CAP_NET_ADMIN` may change or adopt it, which
//! the socket kept in the file-descriptor store across a restart prevents
//! (M21.59; decision 0450).
//!
//! - [`declaration`]: what the build declares of the table -- each set,
//!   and the users whose programs may ask for its elements.
//! - [`file`](mod@file): the declaration as the build writes it and the program
//!   reads it, its writers named by their accounts.
//! - [`admission`]: a request of `de.ts13.atomos.Firewall`, read by
//!   `atomos-firewall-interface`, judged against the declaration and the
//!   caller's user, and made the kernel's elements.
//! - [`compile`]: the ruleset's value made what the kernel is sent -- its
//!   sets, objects, chains and each rule's expressions as nft compiles
//!   the value's text (roadmap M21.57).
//! - [`load`]: what the kernel holds of the table held against the
//!   compiled ruleset, and the one transaction that makes it the ruleset,
//!   keeping the sets' elements and the chains that are as it says.
//! - [`owner`]: the table taken -- created or adopted, its sets declared
//!   in the same transaction -- and each admitted change applied as one
//!   transaction, both read back from the kernel.
//! - [`program`]: the program `atomos-firewall` -- the declaration read,
//!   the table taken on the socket systemd keeps across its restarts, the
//!   packet filter's drift said as the kernel announces each change, and
//!   [`server`]: `de.ts13.atomos.Firewall` served, each caller named by
//!   the kernel (roadmap M21.59).
//!
//! The ruleset's chains and rules and the unit laid on every image
//! (M21.57), the feeds' sets and the connection tracker's settle (M21.58)
//! and the counters (M21.60) come in the rows M21.19 was split into; this
//! crate is where they are built, on these parts.
//!
//! The library is linked by its own program and its tests alone: a caller
//! of the owner links `atomos-firewall-interface`, which the program
//! speaks (§5d rule 4). The build that writes the declaration (M21.57)
//! writes [`atomos_firewall_interface::file::Written`]'s form; a crate of the build that links it
//! takes the form into the interface crate first, as no crate links a
//! program's.
//!
//! A request judged before the owner applies it: the build declares
//! `steer`, which the link agent's user may ask for; the agent's change is
//! admitted as the kernel's element, another user's refused.
//!
//! ```
//! use std::collections::BTreeSet;
//!
//! use atomos_firewall::admission::{Denied, admitted};
//! use atomos_firewall::declaration::{Declaration, Declared};
//! use atomos_firewall_interface::call::{Change, Element};
//! use atomos_netlink::nftables::sets::{Field, Flags, Key, Set};
//! use atomos_netlink::nftables::{TableFamily, TableName};
//!
//! let agent = 990;
//! let declaration = Declaration::new(
//!     TableName {
//!         family: TableFamily::Inet,
//!         name: "atomos".to_owned(),
//!     },
//!     vec![Declared {
//!         set: Set {
//!             name: "steer".to_owned(),
//!             key: Key::of(Field::Ipv4),
//!             flags: Flags::default(),
//!             timeout: None,
//!             size: Some(64),
//!             gc_interval: None,
//!         },
//!         writers: BTreeSet::from([agent]),
//!     }],
//! )?;
//! let change = Change {
//!     set: "steer".to_owned(),
//!     add: vec![Element {
//!         values: vec!["192.0.2.7".to_owned()],
//!         timeout: None,
//!     }],
//!     remove: Vec::new(),
//! };
//! let asked = admitted(&change, agent, &declaration)?;
//! assert_eq!(asked.add()[0].key, [192, 0, 2, 7]);
//! assert_eq!(admitted(&change, 1000, &declaration), Err(Denied::NotAllowed));
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![forbid(unsafe_code)]

pub mod admission;
pub mod command_line;
pub mod compile;
pub mod declaration;
pub mod file;
pub mod load;
pub mod owner;
pub mod program;
pub mod server;

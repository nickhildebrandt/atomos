// SPDX-License-Identifier: Apache-2.0

//! VRRP version 3's state machine for a router pair (RFC 9568; roadmap
//! M21.11, decision 0151): what the atomos Network Manager holds in place
//! of keepalived to keep a router pair's virtual addresses on one member at
//! a time (decision 0128, Q-378).
//!
//! - [`router`]: a member's virtual routers, held as one, a state machine
//!   that decides and does nothing: RFC 9568's, its timers to the
//!   microsecond, with a preemption delay, distinct priorities and a
//!   member's eligibility.
//! - [`life_sign`]: what the router hears its partner say -- a typed life
//!   sign, never bytes from a wire -- and the interval both members say
//!   one every.
//! - [`arp`]: the virtual router's MAC address and the gratuitous ARP an
//!   active member announces its addresses with.
//!
//! ## Why it reads no wire
//!
//! VRRP 3 authenticates nothing: whoever is on a link can send an
//! advertisement, and a forged one keeps a dead partner alive or moves the
//! active role. A pair's life signs therefore travel only inside tunnels
//! between its two members, one per way, and the advertisement does not go
//! on the wire at all (D-20261223-0818-3; the coordinator's ruling of
//! 2026-12-23 on the study vrrpauth). Their codec, their freshness and
//! their keys are roadmap M21.11's authentication, the block
//! `pairlifesigns`'s; what reaches this crate is a life sign already
//! authenticated and fresh, as a value of [`life_sign::LifeSign`].
//!
//! ## Why it is a crate of its own, and why it does nothing
//!
//! The decision which member holds the pair's addresses is a pure function
//! the reconciler holds, so that what holds the addresses is decided by
//! the one writer of the machine's addresses and not by a second one, as
//! keepalived would be. The crate reads no clock, socket or randomness of
//! its own: whoever runs it hands it what was heard and the time on the
//! boot clock, and does what it answers.
//!
//! ## An example
//!
//! A member starts as a backup, tells its standing at its first interval,
//! hears its partner leave, and takes over after its skew, announcing its
//! group's addresses from the virtual router's MAC address:
//!
//! ```
//! use std::time::Duration;
//!
//! use atomos_vrrp::arp;
//! use atomos_vrrp::life_sign::{Interval, LifeSign, Priority, Standing};
//! use atomos_vrrp::router::{self, Configuration, Input, Output, Router, State};
//!
//! let priority = |value| Priority::new(value).ok_or("no priority");
//! let configuration = Configuration {
//!     priority: priority(100)?,
//!     partner: priority(200)?,
//!     interval: Interval::SECOND,
//!     preemption_delay: router::PREEMPTION_DELAY,
//!     links: 1,
//! };
//! let mut member = Router::new(configuration)?;
//! member.step(Input::Start, Duration::ZERO);
//! member.step(Input::Woken, Duration::from_secs(1));
//! let leaving = LifeSign {
//!     standing: Standing::Leaving,
//!     interval: Interval::SECOND,
//! };
//! let left = Duration::from_millis(1_200);
//! member.step(Input::Heard(leaving), left);
//! let skew = router::skew(priority(100)?, Interval::SECOND);
//! assert_eq!(member.deadline(), Some(left + skew));
//! let out = member.step(Input::Woken, left + skew);
//! assert_eq!(member.state(), State::Active);
//! assert!(out.contains(&Output::Announce { link: 0 }));
//! let frame = arp::announcement(10, std::net::Ipv4Addr::new(192, 168, 1, 1));
//! assert_eq!(frame.get(6..12), Some(&arp::virtual_mac(10)[..]));
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![forbid(unsafe_code)]

pub mod arp;
pub mod life_sign;
pub mod router;

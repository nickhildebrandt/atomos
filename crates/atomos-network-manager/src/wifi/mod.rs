// SPDX-License-Identifier: Apache-2.0

//! Wi-Fi Personal (roadmap M21.12): a card's station joining a network of
//! the plan's or a person's through `wpa_supplicant`, which holds all of
//! Wi-Fi's cryptography (research atomos-network-manager, sections 4.4 and
//! 6; the owner's A-4 of 2026-12-18).
//!
//! - [`security`]: how a network is secured, and the one block a profile
//!   joins it with.
//! - [`station`]: one card's station, a pure state machine -- scans,
//!   joining, a passphrase refused, roaming that keeps the address.
//! - [`driver`]: the station driven over `wpa_supplicant`'s bus.
//! - [`address`]: the card's hardware address on each network.
//! - [`card`]: that address set on the card before each join.
//! - [`rfkill`]: the kernel's radio switches, read and set.

pub mod address;
pub mod card;
pub mod driver;
pub mod rfkill;
pub mod security;
pub mod station;
